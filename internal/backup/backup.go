// Package backup is darban-core backup: the archives of the CA, what goes in them, how one is checked before anything
// is restored, and how server.conf is written again from the template of this tool's setup.
//
// Nothing here runs anything taken from an archive. Every member is read as data: its name must be one of the closed
// list, its bytes are checked for the kind of file that name says it is, and only then is it written, under that name,
// into an empty folder the caller gives. Nothing is written outside the paths given.
package backup

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strconv"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// Usage is the part of darban-core's usage about backups.
const Usage = `
darban-core backup COMMAND [options]: the archives of the CA (lib/darban/backup.sh, lib/darban/restore.sh).
  pack --out TAR --inner JSON --pki DIR --server DIR --config DIR --ledger DIR --host NAME --version V
       --server-id FILE --backups DIR [--identity FILE] [--programs FILE] [--users DIR]
       [--usage DIR]
           writes the archive of the closed list and its inner manifest; prints content=<hash> and the facts the
           outer manifest needs. --server-id is this server's ID, made once when it is not there; --backups is the
           folder of the backups, whose manifests give the next sequence number; --identity is the identity
           directory, in the backup when it is there; --programs is the store of the programs, programs.json, in the
           backup when it is there (it holds the hashes of their keys, never a key); --users is the users' folder:
           each user's file and the plans, in the backup when they are there; --usage is the folder of what they have used: each
           user's file, in the backup when it is there and can be read.
  outer --inner JSON --archive FILE --encryption recipient|passphrase [--recipient KEY]
           prints the manifest kept beside an encrypted archive; --recipient is the public key it is locked with, whose
           fingerprint goes in the manifest
  fingerprint --key KEY
           prints the short fingerprint of a public key
  check --archive TAR --stage DIR
           checks every member against the closed list and the manifest inside, and only then writes them into
           the empty folder DIR; prints key=value lines
  conf --conf FILE --server-dir DIR --user darban-openvpn|nobody
           prints server.conf written again from the template, with only the allowed parameters of the old one;
           notes go to standard error
  value --manifest JSON --archive FILE --field NAME
           prints one value of an outer manifest, when the archive beside it still has the checksum it recorded
  prune --dir DIR --keep N [--made NAME]
           deletes all but the newest N backups by their sequence number; never the one just made, nor the one
           latest.tar.age names
A refusal is "REFUSED: <reason>" on standard error with exit status 2; value exits 1 when it has no value.
`

// Schema is the version of the manifest. A backup of another schema is never restored (C.16.4).
const Schema = 1

// The limits of an archive, which Pack and Check share (limits). They hold, with room to spare, a server of the
// scale baseline: 1,000 valid clients, each with its certificate, key and request, and 8,999 revoked ones, whose rows
// stay in index.txt, whose serials stay in the CRL and whose records of when they were seen stay in the ledger. That
// is about 13,000 members and 15 MiB.
const (
	// MaxMembers counts every header of the archive, the manifest and any folder included.
	MaxMembers = 40000
	// MaxFile is the most bytes of a member that none of the limits below names.
	MaxFile = 1024 * 1024
	// MaxIndex is the most bytes of pki/index.txt: a row is about 92 bytes, so about 90,000 rows.
	MaxIndex = 8 * 1024 * 1024
	// MaxCRL is the most bytes of a CRL: about 70 bytes of PEM for each revoked serial, so about 110,000.
	MaxCRL = 8 * 1024 * 1024
	// MaxManifest is the most bytes of a manifest: one entry for each member, at most about 250 bytes each.
	MaxManifest = 16 * 1024 * 1024
	// MaxTotal is the most bytes of all the members together; Check holds them all in memory.
	MaxTotal = 64 * 1024 * 1024
)

// maxSize is the most bytes a member of kind k may hold.
func maxSize(k kind) int64 {
	switch k {
	case kindManifest:
		return MaxManifest
	case kindIndex:
		return MaxIndex
	case kindCRL:
		return MaxCRL
	case kindIdentity:
		return identity.MaxSize
	case kindPrograms:
		return programs.MaxSize
	case kindUser:
		return users.MaxRecord
	case kindPlans:
		return users.MaxPlansFile
	case kindUsage:
		return usage.MaxFile
	}
	return MaxFile
}

// limits is the precondition Pack and Check share: how many members an archive holds, how large each one is for its
// kind, and how large they are together. Pack counts what it is about to write with it, and Check what it reads, so
// a backup is never made that Check would refuse for its size.
type limits struct {
	count int
	total int64
}

// member counts one more header of the archive, a folder or a file.
func (l *limits) member() error {
	l.count++
	if l.count > MaxMembers {
		return refuse("more than %d members", MaxMembers)
	}
	return nil
}

// file counts the bytes of a regular member of kind k, after member counted its header.
func (l *limits) file(name string, k kind, size int64) error {
	if most := maxSize(k); size > most {
		return refuse("member %s is larger than %d bytes", say(name), most)
	}
	l.total += size
	if l.total > MaxTotal {
		return refuse("the members together are larger than %d bytes", MaxTotal)
	}
	return nil
}

// Mark is the first line of a server.conf made by this tool's setup.
const Mark = "# Created by Darban OVPN server-setup."

const name = `[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}`

// kind is what a member holds, so that its bytes are checked as that, and as nothing else.
type kind int

const (
	kindManifest  kind = iota
	kindCert           // PEM certificates, each one parsed
	kindKey            // PEM private keys
	kindRequest        // PEM certificate requests
	kindCRL            // text; restore.sh says when it cannot be read and makes a new one
	kindIndex          // the CA database of OpenSSL: tab-separated rows
	kindAttr           // index.txt.attr: "key = value" lines
	kindSerial         // one hexadecimal number
	kindText           // server.conf and the tls-crypt key: text, read later by their own parsers
	kindSettings       // /etc/darban/config: KEY=value lines, never sourced
	kindDomain         // /etc/darban/domain: the server's address
	kindEndpoints      // /etc/darban/endpoints: where profiles point, read as internal/settings reads it
	kindRecord         // a record of when a client was seen: key=value lines
	kindIdentity       // the identity directory: JSON, read as internal/identity reads it
	kindPrograms       // the programs: JSON, read as internal/programs reads it
	kindUser           // a user and their profiles: JSON, read as internal/users reads it
	kindPlans          // the plans: JSON, read as internal/users reads them
	kindUsage          // what a user has used: JSON, read as internal/usage reads it
)

type entry struct {
	pattern *regexp.Regexp
	kind    kind
}

// closed is the list of what an archive may hold. Anything else refuses the whole archive. A store adds its file here,
// with the version it writes into Stores: the identity directory (G19a) and the users (G20) have.
var closed = func() []entry {
	list := []struct {
		pattern string
		kind    kind
	}{
		{`manifest\.json`, kindManifest},
		{`pki/ca\.crt`, kindCert},
		{`pki/private/ca\.key`, kindKey},
		{`pki/index\.txt`, kindIndex},
		{`pki/index\.txt\.attr`, kindAttr},
		{`pki/serial`, kindSerial},
		{`pki/crl\.pem`, kindCRL},
		{`pki/issued/` + name + `\.crt`, kindCert},
		{`pki/private/` + name + `\.key`, kindKey},
		{`pki/reqs/` + name + `\.req`, kindRequest},
		{`server/ca\.crt`, kindCert},
		{`server/server\.crt`, kindCert},
		{`server/server\.key`, kindKey},
		{`server/tls-crypt\.key`, kindText},
		{`server/crl\.pem`, kindCRL},
		{`server/server\.conf`, kindText},
		{`darban/config`, kindSettings},
		{`darban/domain`, kindDomain},
		{`darban/endpoints`, kindEndpoints},
		{`darban/identity`, kindIdentity},
		{`darban/programs`, kindPrograms},
		{`clients/` + name, kindRecord},
		{`users/[0-9a-f]{32}\.json`, kindUser},
		{`users/plans\.json`, kindPlans},
		{`usage/[0-9a-f]{32}\.json`, kindUsage},
	}
	out := make([]entry, len(list))
	for i, e := range list {
		out[i] = entry{regexp.MustCompile(`^` + e.pattern + `$`), e.kind}
	}
	return out
}()

// dirs are the folders an archive may name.
var dirs = map[string]bool{"pki": true, "pki/private": true, "pki/issued": true, "pki/reqs": true, "server": true,
	"darban": true, "clients": true, "users": true, "usage": true}

// required are the members without which a backup restores no server.
var required = []string{"pki/ca.crt", "pki/private/ca.key", "pki/index.txt", "server/server.conf", "server/server.crt",
	"server/server.key", "server/tls-crypt.key"}

// memberKind is the kind of a member of the closed list, and false for a name not on it.
func memberKind(member string) (kind, bool) {
	for _, e := range closed {
		if e.pattern.MatchString(member) {
			return e.kind, true
		}
	}
	return 0, false
}

// Refused is the reason an archive, or a server.conf, is not restored, or a backup not made.
type Refused struct{ Reason string }

func (r *Refused) Error() string { return r.Reason }

func refuse(format string, args ...any) error { return &Refused{fmt.Sprintf(format, args...)} }

var errUsage = errors.New("usage")

// errNoValue is value's answer when the manifest gives none: exit 1, nothing said.
var errNoValue = errors.New("no value")

// Run is darban-core backup.
func Run(args []string, stdout, stderr io.Writer) int {
	err := run(args, stdout, stderr)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(stderr, Usage)
		return 2
	case errors.Is(err, errNoValue):
		return 1
	}
	var refused *Refused
	if errors.As(err, &refused) {
		fmt.Fprintf(stderr, "REFUSED: %s\n", refused.Reason)
		return 2
	}
	fmt.Fprintf(stderr, "REFUSED: %s\n", err)
	return 2
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	command := args[0]
	flags := flag.NewFlagSet("backup "+command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	opt := map[string]*string{}
	var scratch *bool
	str := func(names ...string) {
		for _, n := range names {
			opt[n] = flags.String(n, "", "")
		}
	}
	switch command {
	case "pack":
		str("out", "inner", "pki", "server", "config", "ledger", "host", "version", "server-id", "backups")
		opt["identity"] = flags.String("identity", "", "")
		opt["programs"] = flags.String("programs", "", "")
		opt["users"] = flags.String("users", "", "")
		opt["usage"] = flags.String("usage", "", "")
	case "outer":
		str("inner", "archive", "encryption")
		opt["recipient"] = flags.String("recipient", "", "")
	case "fingerprint":
		str("key")
	case "check":
		str("archive", "stage")
		scratch = flags.Bool("scratch", false, "")
	case "conf":
		str("conf", "server-dir", "user")
	case "value":
		str("manifest", "archive", "field")
	case "prune":
		str("dir", "keep")
		opt["made"] = flags.String("made", "", "")
	default:
		return errUsage
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errUsage
	}
	for n, v := range opt {
		if *v == "" && n != "made" && n != "identity" && n != "programs" && n != "users" && n != "usage" && n != "recipient" {
			return errUsage
		}
	}
	o := func(n string) string { return *opt[n] }
	switch command {
	case "pack":
		return Pack(PackOptions{Out: o("out"), Inner: o("inner"), PKI: o("pki"), Server: o("server"),
			Config: o("config"), Ledger: o("ledger"), Host: o("host"), Version: o("version"),
			ServerIDFile: o("server-id"), Backups: o("backups"), Identity: o("identity"), Programs: o("programs"),
			Users: o("users"), Usage: o("usage")}, stdout)
	case "outer":
		if o("encryption") != "recipient" && o("encryption") != "passphrase" {
			return errUsage
		}
		return Outer(o("inner"), o("archive"), o("encryption"), o("recipient"), stdout)
	case "fingerprint":
		_, err := fmt.Fprintln(stdout, KeyFingerprint(o("key")))
		return err
	case "check":
		if *scratch {
			return CheckScratch(o("archive"), o("stage"), stdout)
		}
		return Check(o("archive"), o("stage"), stdout)
	case "conf":
		if _, ok := openvpnUsers[o("user")]; !ok {
			return errUsage
		}
		return Conf(o("conf"), o("server-dir"), o("user"), stdout, stderr)
	case "value":
		return Value(o("manifest"), o("archive"), o("field"), stdout)
	default:
		keep, err := strconv.Atoi(o("keep"))
		if err != nil || keep < 1 {
			return errUsage
		}
		return Prune(o("dir"), keep, o("made"))
	}
}
