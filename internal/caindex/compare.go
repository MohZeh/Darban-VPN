package caindex

import (
	"errors"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/certcheck"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// Dropped compares a new CRL (o.CRL) with the published one (o.Published), for darban_crl_dropped_serials in
// lib/common.sh, and writes
//
//	compared  signed|none
//	dropped   <serial>
//
// One dropped for each serial the published CRL revokes and the new one does not, in the order of the published CRL,
// unless its certificate has expired: publishing the new one would let that client in again. A certificate the
// database does not have, or whose end cannot be read, has not expired. "none" is a published file that is missing, is
// no CRL, or is not signed by the CA of this PKI: it is no evidence, so it can never block a repair. Whatever else
// cannot be read is an error, and never an agreement.
func Dropped(w *records.Writer, idx *Index, o Options) error {
	published, err := certcheck.SignedSerials(o.Published, o.ca())
	if errors.Is(err, certcheck.ErrNotSigned) {
		w.Write("compared", "none")
		return nil
	}
	if err != nil {
		return err
	}
	kept, err := certcheck.Serials(o.CRL, o.ca())
	if err != nil {
		return err
	}
	included, rows := map[string]bool{}, idx.bySerial()
	for _, serial := range kept {
		included[serial] = true
	}
	w.Write("compared", "signed")
	for _, serial := range published {
		if included[serial] {
			continue
		}
		if rows[serial].ended(o.Now) {
			continue
		}
		w.Write("dropped", serial)
	}
	return nil
}

// Unknown compares a CRL (o.CRL, whose signature the caller has verified) with the database, for
// darban_crl_unknown_serials in lib/common.sh, and writes
//
//	compared  signed
//	unknown   <serial>
//
// One unknown for each serial the CRL revokes and the database does not call revoked, in the order of the CRL, unless its
// certificate has expired: the database is then older than the CRL, as one put back from an old copy. A CRL that cannot
// be read is an error, worded as the manager words it.
func Unknown(w *records.Writer, idx *Index, o Options) error {
	serials, err := serialsOn(o.CRL, o.ca())
	if err != nil {
		return err
	}
	rows := idx.bySerial()
	w.Write("compared", "signed")
	for _, serial := range serials {
		if rows[serial].State == "R" {
			continue
		}
		if rows[serial].ended(o.Now) {
			continue
		}
		w.Write("unknown", serial)
	}
	return nil
}

// ca is the certificate of the CA of this PKI.
func (o Options) ca() string { return o.PKI + "/ca.crt" }

// serialsOn are the serials a CRL revokes. What is wrong with one that cannot be read is worded as the manager words it.
func serialsOn(path, ca string) ([]string, error) {
	serials, err := CRLSerials(path, ca)
	if err == ErrCRLSerial {
		return nil, indexError("Malformed serial in CRL.")
	}
	if err != nil {
		return nil, indexError("Could not read the serials of the CRL.")
	}
	return serials, nil
}

// bySerial are the records of the database by serial. One it does not have is the zero Row: not revoked, and not ended.
func (idx *Index) bySerial() map[string]Row {
	rows := make(map[string]Row, len(idx.Rows))
	for _, row := range idx.Rows {
		rows[row.Norm] = row
	}
	return rows
}

// ended is whether the certificate has expired. One whose end cannot be read has not.
func (row Row) ended(now int64) bool {
	end, ok := ExpiryEpoch(row.Expiry)
	return ok && end <= now
}

// History compares the database of a backup with this server's (o.Live), for restore_history in lib/darban/restore.sh,
// and writes
//
//	history  known|unknown
//	undone   <serial> [<name>]
//	revoked  <serial> [<name>]
//
// known: o.Live is the database of the backup's CA (o.SameCA), and says one thing of each certificate. undone is what
// this server knows and the backup does not, once for each serial: a certificate issued after the backup, in any state,
// or revoked after it, by the database first and then by the CRL (o.CRL, whose signature the caller has verified), which
// holds the revocations even when the database is gone. V to E is only time passing. revoked is one that is revoked in
// the backup and not here. The name is the backup's; for undone, this server's when the backup has none.
func History(w *records.Writer, backup *Index, o Options) error {
	var listed []string
	if o.CRL != "" {
		var err error
		if listed, err = certcheck.Serials(o.CRL, o.ca()); err != nil {
			return err
		}
	}
	// A database that cannot be read still gives the names it can.
	data, err := Load(o.Live)
	if err != nil {
		data = nil
	}
	known := backup.bySerial()
	liveNames := namesIn(data)
	noted := map[string]bool{}
	undone := func(serial string) {
		if noted[serial] {
			return
		}
		noted[serial] = true
		name := subjectName(known[serial].Subject)
		if name == "" {
			name = liveNames[serial]
		}
		writeNamed(w, "undone", serial, name)
	}

	var live []Row
	if o.SameCA {
		if idx, err := Parse(IndexPath(o.Live), data); err == nil {
			live = idx.Rows
		}
	}
	if len(live) > 0 {
		w.Write("history", "known")
	} else {
		w.Write("history", "unknown")
	}
	for _, row := range live {
		was, issued := known[row.Norm]
		switch {
		case !issued, row.State == "R" && was.State != "R":
			undone(row.Norm)
		case was.State == "R" && row.State != "R":
			writeNamed(w, "revoked", row.Norm, subjectName(was.Subject))
		}
	}
	for _, serial := range listed {
		if known[serial].State != "R" {
			undone(serial)
		}
	}
	return nil
}

// namesIn are the names of a database by serial, of every line that has one, also when others are malformed: the first
// line of a serial counts.
func namesIn(data []byte) map[string]string {
	names := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\x00", ""), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 6 {
			continue
		}
		norm, err := NormSerial(fields[3])
		if err != nil {
			continue
		}
		if _, seen := names[norm]; !seen {
			names[norm] = subjectName(fields[5])
		}
	}
	return names
}

// subjectName is the last common name of a subject as index.txt writes it, "/C=US/CN=alice", or "" without one.
func subjectName(subject string) string {
	if at := strings.LastIndex(subject, "/CN="); at >= 0 {
		subject = subject[at+len("/CN="):]
	}
	name, _, _ := strings.Cut(subject, "/")
	return name
}

// writeNamed leaves out a name that is empty, which a record cannot hold.
func writeNamed(w *records.Writer, kind, serial, name string) {
	if name == "" {
		w.Write(kind, serial)
		return
	}
	w.Write(kind, serial, name)
}
