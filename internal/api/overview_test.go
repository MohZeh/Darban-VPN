//go:build linux

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/jobs"
	"github.com/MohZeh/Darban-VPN/v2/internal/node"
	"github.com/MohZeh/Darban-VPN/v2/internal/settings"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

const (
	nothingWaits = `{"version":1,"kind":"result","command":"settings pending","status":"ok","exit":0,"reason":null,"records":[]}`
	aDay         = 24 * time.Hour
)

// overview is a server on which nothing needs attention: its CA, its certificates and its CRL far from their end, no list
// in use, no job, no user with an end, and no change that waits.
type overview struct {
	*server
	dir  string
	ca   *x509.Certificate
	key  *ecdsa.PrivateKey
	path func(name string) string
}

func newOverview(t *testing.T) *overview {
	t.Helper()
	srv := newServer(t)
	srv.answer = nothingWaits
	dir := t.TempDir()
	o := &overview{server: srv, dir: dir, path: func(name string) string { return filepath.Join(dir, name) }}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o.key = key
	srv.engine.conf = o.path("server.conf")
	srv.Host.CA, srv.Host.LinkCert, srv.Host.Geo = o.path("ca.crt"), o.path("link.pem"), dir
	srv.Host.Settings = settings.Files{Config: o.path("config"), ServerConf: srv.engine.conf}
	o.put("server.conf", "server 10.8.0.0 255.255.255.0\ncert server.crt\ncrl-verify crl.pem\n")
	o.put("config", "LINK_HOURS=12\n")
	o.authority(1000 * aDay)
	o.cert("server.crt", 100*aDay, 900*aDay)
	o.cert("link.pem", 10*aDay, 80*aDay)
	o.crl(30 * aDay)
	return o
}

func (o *overview) put(name, text string) {
	o.t.Helper()
	if err := os.WriteFile(o.path(name), []byte(text), 0o600); err != nil {
		o.t.Fatal(err)
	}
}

func (o *overview) block(name, kind string, der []byte, err error) {
	o.t.Helper()
	if err != nil {
		o.t.Fatal(err)
	}
	o.put(name, string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})))
}

// authority writes the CA, which ends after left.
func (o *overview) authority(left time.Duration) {
	o.t.Helper()
	made := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: o.now.Add(-100 * aDay),
		NotAfter: o.now.Add(left), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1}}
	der, err := x509.CreateCertificate(rand.Reader, made, made, &o.key.PublicKey, o.key)
	o.block("ca.crt", "CERTIFICATE", der, err)
	if o.ca, err = x509.ParseCertificate(der); err != nil {
		o.t.Fatal(err)
	}
}

// cert writes a certificate of the CA, made some time ago, which ends after left.
func (o *overview) cert(name string, ago, left time.Duration) {
	o.t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "host"},
		NotBefore: o.now.Add(-ago), NotAfter: o.now.Add(left)}, o.ca, &o.key.PublicKey, o.key)
	o.block(name, "CERTIFICATE", der, err)
}

func (o *overview) crl(left time.Duration) {
	o.t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: o.now.Add(-aDay),
		NextUpdate: o.now.Add(left)}, o.ca, o.key)
	o.block("crl.pem", "X509 CRL", der, err)
}

// job makes a job of kind and lets it end.
func (o *overview) job(kind string, end func(id string) (jobs.Job, error)) string {
	o.t.Helper()
	o.now = o.now.Add(time.Second)
	j, err := o.Jobs.New(kind, "root", "", 1)
	if err == nil && end != nil {
		_, err = end(j.ID)
	}
	if err != nil {
		o.t.Fatal(err)
	}
	return j.ID
}

func (o *overview) fail(id string) (jobs.Job, error) { return o.Jobs.Fail(id, "no /root/key here", "") }
func (o *overview) done(id string) (jobs.Job, error) { return o.Jobs.Finish(id, "done") }

// days gives a user a duration that ends after left.
func (o *overview) days(id string, left time.Duration) int64 {
	ends := o.now.Add(left).Unix()
	o.set(id, func(u map[string]any) { u["duration"], u["start"], u["started"] = 30, "at", ends-30*86400 })
	return ends
}

// volume gives a user a limit of 1000 bytes, of which used are used.
func (o *overview) volume(id, profile string, used uint64) {
	o.t.Helper()
	o.set(id, func(u map[string]any) { u["volume"] = 1000 })
	o.moves(o.now.Unix(), profile, used)
}

func (o *overview) attention() v1.Attention {
	o.t.Helper()
	var out v1.Attention
	result(o.t, o.as(o.owner, "overview.attention", `{}`), &out)
	return out
}

// waits is the answer of darban settings pending for a change that waits.
func waits(plan string, deadline int64) string {
	return fmt.Sprintf(`{"version":1,"kind":"result","command":"settings pending","status":"ok","exit":0,"reason":null,"records":[`+
		`{"kind":"waiting","fields":{"plan":%q,"deadline":"%d","left":"60","links_move":"false"}}]}`, plan, deadline)
}

// Each kind on its own, with the limit it begins at: just before it nothing needs attention.
func TestEachKindOfAttention(t *testing.T) {
	at := func(o *overview, d time.Duration) int64 { return o.now.Add(d).Unix() }
	date := func(o *overview, days int) string {
		return "date " + o.now.UTC().AddDate(0, 0, -days).Format(time.DateOnly) + "\nnames 5\n"
	}
	midnight := func(o *overview, days int) int64 {
		return o.now.UTC().Truncate(aDay).AddDate(0, 0, -days).Unix()
	}
	for name, make := range map[string]func(o *overview) []v1.AttentionItem{
		"nothing": func(o *overview) []v1.AttentionItem { return nil },
		"a user who expires soon": func(o *overview) []v1.AttentionItem {
			ends := o.days(o.sara, 3*aDay)
			o.days(o.omid, 3*aDay+time.Second)
			return []v1.AttentionItem{{Kind: v1.AttentionUserExpiring, Object: o.sara, Name: "Sara", Time: ends}}
		},
		"a user within the time the owner set": func(o *overview) []v1.AttentionItem {
			o.put("config", "USER_ENDING_DAYS=07\n")
			ends := o.days(o.sara, 7*aDay)
			o.days(o.omid, 7*aDay+time.Second)
			return []v1.AttentionItem{{Kind: v1.AttentionUserExpiring, Object: o.sara, Name: "Sara", Time: ends}}
		},
		"a user outside the shorter time the owner set": func(o *overview) []v1.AttentionItem {
			o.put("config", "USER_ENDING_DAYS=1\n")
			o.days(o.sara, aDay+time.Second)
			return nil
		},
		"a time the settings refuse is the default": func(o *overview) []v1.AttentionItem {
			o.put("config", "USER_ENDING_DAYS=31\n")
			ends := o.days(o.sara, 3*aDay)
			o.days(o.omid, 3*aDay+time.Second)
			return []v1.AttentionItem{{Kind: v1.AttentionUserExpiring, Object: o.sara, Name: "Sara", Time: ends}}
		},
		"an empty time is the default": func(o *overview) []v1.AttentionItem {
			o.put("config", "USER_ENDING_DAYS=\n")
			ends := o.days(o.sara, 3*aDay)
			o.days(o.omid, 3*aDay+time.Second)
			return []v1.AttentionItem{{Kind: v1.AttentionUserExpiring, Object: o.sara, Name: "Sara", Time: ends}}
		},
		"a user who has expired": func(o *overview) []v1.AttentionItem {
			ends := o.days(o.sara, 0)
			return []v1.AttentionItem{{Kind: v1.AttentionUserExpiring, Object: o.sara, Name: "Sara", Time: ends, Ended: true}}
		},
		"a user near the volume limit": func(o *overview) []v1.AttentionItem {
			o.volume(o.sara, saraProfile, 900)
			o.volume(o.omid, omidProfile, 899)
			return []v1.AttentionItem{{Kind: v1.AttentionUserVolume, Object: o.sara, Name: "Sara"}}
		},
		"a volume that starts again": func(o *overview) []v1.AttentionItem {
			o.volume(o.sara, saraProfile, 950)
			start := o.now.Add(-2 * aDay).Unix()
			o.set(o.sara, func(u map[string]any) { u["reset"], u["created"] = users.Reset30, start })
			return []v1.AttentionItem{{Kind: v1.AttentionUserVolume, Object: o.sara, Name: "Sara", Time: start + 30*86400}}
		},
		"a volume that is used up": func(o *overview) []v1.AttentionItem {
			o.volume(o.sara, saraProfile, 1000)
			return []v1.AttentionItem{{Kind: v1.AttentionUserVolume, Object: o.sara, Name: "Sara", Ended: true}}
		},
		"a volume from the part the owner set": func(o *overview) []v1.AttentionItem {
			o.put("config", "USER_VOLUME_PERCENT=50\n")
			o.volume(o.sara, saraProfile, 500)
			o.volume(o.omid, omidProfile, 499)
			return []v1.AttentionItem{{Kind: v1.AttentionUserVolume, Object: o.sara, Name: "Sara"}}
		},
		"a part the settings refuse is the default": func(o *overview) []v1.AttentionItem {
			o.put("config", "USER_VOLUME_PERCENT=49\n")
			o.volume(o.sara, saraProfile, 900)
			o.volume(o.omid, omidProfile, 899)
			return []v1.AttentionItem{{Kind: v1.AttentionUserVolume, Object: o.sara, Name: "Sara"}}
		},
		"a suspended user": func(o *overview) []v1.AttentionItem {
			o.days(o.sara, aDay)
			o.volume(o.sara, saraProfile, 1000)
			o.set(o.sara, func(u map[string]any) { u["status"] = "suspended" })
			return nil
		},
		"a setting that waits": func(o *overview) []v1.AttentionItem {
			plan := strings.Repeat("e", 32)
			o.answer = waits(plan, at(o, time.Minute))
			return []v1.AttentionItem{{Kind: v1.AttentionSettingsPending, Object: plan, Time: at(o, time.Minute)}}
		},
		"the CRL": func(o *overview) []v1.AttentionItem {
			o.crl(7*aDay - time.Second)
			return []v1.AttentionItem{{Kind: v1.AttentionCRLEnding, Time: at(o, 7*aDay-time.Second)}}
		},
		"the CRL after the one of another CA": func(o *overview) []v1.AttentionItem {
			key := o.key
			var err error
			if o.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
				o.t.Fatal(err)
			}
			o.crl(90 * aDay)
			other, err := os.ReadFile(o.path("crl.pem"))
			if err != nil {
				o.t.Fatal(err)
			}
			o.key = key
			o.crl(6 * aDay)
			own, err := os.ReadFile(o.path("crl.pem"))
			if err != nil {
				o.t.Fatal(err)
			}
			o.put("crl.pem", string(other)+string(own))
			return []v1.AttentionItem{{Kind: v1.AttentionCRLEnding, Time: at(o, 6*aDay)}}
		},
		"a CRL with 7 days": func(o *overview) []v1.AttentionItem { o.crl(7 * aDay); return nil },
		"the CA": func(o *overview) []v1.AttentionItem {
			o.authority(31*aDay - time.Second)
			return []v1.AttentionItem{{Kind: v1.AttentionCertEnding, Object: v1.CertificateCA, Time: at(o, 31*aDay-time.Second)}}
		},
		"a CA with 31 days": func(o *overview) []v1.AttentionItem { o.authority(31 * aDay); return nil },
		"the server's certificate": func(o *overview) []v1.AttentionItem {
			o.cert("server.crt", aDay, 5*aDay)
			return []v1.AttentionItem{{Kind: v1.AttentionCertEnding, Object: v1.CertificateServer, Time: at(o, 5*aDay)}}
		},
		"the server's certificate has ended": func(o *overview) []v1.AttentionItem {
			o.cert("server.crt", 9*aDay, -aDay)
			return []v1.AttentionItem{{Kind: v1.AttentionCertEnding, Object: v1.CertificateServer, Time: at(o, -aDay), Ended: true}}
		},
		"the links' certificate": func(o *overview) []v1.AttentionItem {
			o.cert("link.pem", 60*aDay, 30*aDay)
			return []v1.AttentionItem{{Kind: v1.AttentionCertEnding, Object: v1.CertificateLinks, Time: at(o, 30*aDay)}}
		},
		"a short links' certificate with more than a third left": func(o *overview) []v1.AttentionItem {
			o.cert("link.pem", 3*aDay, 3*aDay)
			return nil
		},
		"a links' certificate made on this server": func(o *overview) []v1.AttentionItem {
			o.authority(20 * aDay)
			data, _ := os.ReadFile(o.path("ca.crt"))
			o.authority(1000 * aDay)
			o.put("link.pem", string(data))
			return nil
		},
		"no links' certificate": func(o *overview) []v1.AttentionItem { os.Remove(o.path("link.pem")); return nil },
		"a job that failed": func(o *overview) []v1.AttentionItem {
			o.job("backup.now", o.done)
			id := o.job("backup.now", o.fail)
			o.job("geo.refresh", o.done)
			return []v1.AttentionItem{{Kind: v1.AttentionJobFailed, Object: id, Name: "backup.now", Time: o.now.Unix() - 1}}
		},
		"a job done in part": func(o *overview) []v1.AttentionItem {
			id := o.job("backup.now", func(id string) (jobs.Job, error) { return o.Jobs.Partial(id, "made", "not sent") })
			return []v1.AttentionItem{{Kind: v1.AttentionJobFailed, Object: id, Name: "backup.now", Time: o.now.Unix()}}
		},
		"a job that succeeded later": func(o *overview) []v1.AttentionItem {
			o.job("backup.now", o.fail)
			o.job("backup.now", o.done)
			return nil
		},
		"a restore that was undone": func(o *overview) []v1.AttentionItem {
			o.job("restore.run", o.fail)
			o.job("restore.rollback", o.done)
			return nil
		},
		"a failed job, and one that runs": func(o *overview) []v1.AttentionItem {
			id := o.job("backup.now", o.fail)
			ended := o.now.Unix()
			o.job("backup.now", nil)
			return []v1.AttentionItem{{Kind: v1.AttentionJobFailed, Object: id, Name: "backup.now", Time: ended}}
		},
		"a list not refreshed": func(o *overview) []v1.AttentionItem {
			o.put("config", "BLOCK_COUNTRIES=ir ru\nNAME_LISTS=ads abroad\n")
			o.put("ir.info", date(o, 8))
			o.put("ru.info", date(o, 7))
			o.put("names-ads.info", date(o, 14))
			o.put("names-abroad.info", date(o, 15))
			o.put("names-malware.info", date(o, 90)) // not in use
			return []v1.AttentionItem{{Kind: v1.AttentionListStale, Object: "abroad", Time: midnight(o, 15)},
				{Kind: v1.AttentionListStale, Object: "ir", Time: midnight(o, 8)}}
		},
		"a list that was never there": func(o *overview) []v1.AttentionItem {
			o.put("config", "BLOCK_COUNTRIES=ir\n")
			return []v1.AttentionItem{{Kind: v1.AttentionListStale, Object: "ir"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOverview(t)
			want := make(o)
			got := o.attention()
			if !slices.Equal(got.Items, want) || got.More != 0 || len(got.Unread) != 0 {
				t.Errorf("got %+v, want %+v", got, want)
			}
			if len(o.asked) != 1 || !slices.Equal(o.asked[0], []string{"settings", "pending", "--json", "--"}) {
				t.Errorf("darban was asked %v, want settings pending once", o.asked)
			}
		})
	}
}

// The most urgent first, and never more than the bound: what is left out is counted, and is of the users.
func TestTheOrderAndTheBoundOfAttention(t *testing.T) {
	o := newOverview(t)
	o.job("backup.now", o.fail)
	o.job("cert.get", o.fail)
	o.cert("server.crt", 9*aDay, -aDay)
	o.crl(2 * aDay)
	o.put("config", "BLOCK_COUNTRIES=ir\nUSER_ENDING_DAYS=30\n")
	o.answer = waits(strings.Repeat("e", 32), o.now.Unix()+60)
	o.days(o.sara, -aDay)
	o.days(o.omid, -2*aDay)
	by := identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: o.owner.id}}
	const more = 99
	for i := range more {
		u, err := o.Host.Users.Create(by, users.NewUser{Name: fmt.Sprintf("u%02d", i)})
		if err != nil {
			t.Fatal(err)
		}
		o.days(u.ID, time.Duration(more-i)*time.Hour)
	}
	got := o.attention()
	if len(got.Items) != v1.AttentionMax || got.More != 6+more+2-v1.AttentionMax || len(got.Unread) != 0 {
		t.Fatalf("%d items, %d more, unread %v", len(got.Items), got.More, got.Unread)
	}
	var first []string
	for _, item := range got.Items[:8] {
		first = append(first, item.Kind+" "+item.Object+item.Name)
	}
	want := []string{"certificate_ending server", "settings_pending " + strings.Repeat("e", 32), "crl_ending ", "job_failed ", "job_failed ",
		"list_stale ir", "user_expiring ", "user_expiring "}
	for i := range want {
		if !strings.HasPrefix(first[i], want[i]) {
			t.Errorf("item %d is %q, want %q", i, first[i], want[i])
		}
	}
	if got.Items[3].Name != "cert.get" || got.Items[6].Name != "u98" || got.Items[7].Name != "u97" {
		t.Errorf("not the latest job, and the user who ends first, first: %+v", got.Items[3:8])
	}

	// With room for them, the users whose time is up come last, the latest first.
	o = newOverview(t)
	o.days(o.sara, -2*aDay)
	o.days(o.omid, -aDay)
	u, err := o.Host.Users.Create(identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: o.owner.id}}, users.NewUser{Name: "Kian"})
	if err != nil {
		t.Fatal(err)
	}
	o.days(u.ID, 2*aDay)
	var names []string
	for _, item := range o.attention().Items {
		names = append(names, item.Name)
	}
	if !slices.Equal(names, []string{"Kian", "Omid", "Sara"}) {
		t.Errorf("the users: %v", names)
	}

	// Those near their volume limit are between them, the fullest first, and whoever has used all of it is refused already too.
	o.volume(o.sara, saraProfile, 910)
	o.volume(o.omid, omidProfile, 920)
	names = nil
	for _, item := range o.attention().Items {
		names = append(names, item.Kind+" "+item.Name)
	}
	if want := []string{"user_expiring Kian", "user_volume Omid", "user_volume Sara", "user_expiring Omid", "user_expiring Sara"}; !slices.Equal(names, want) {
		t.Errorf("the users with a volume: %v, want %v", names, want)
	}
	o.moves(o.now.Unix(), omidProfile, 1000)
	names = nil
	for _, item := range o.attention().Items {
		names = append(names, item.Kind+" "+item.Name)
	}
	if want := []string{"user_expiring Kian", "user_volume Sara", "user_volume Omid", "user_expiring Omid", "user_expiring Sara"}; !slices.Equal(names, want) {
		t.Errorf("the users once a volume is used up: %v, want %v", names, want)
	}
}

// A source that cannot be read is named by its kind, hides no other, and says nothing of a path.
func TestAttentionWithASourceThatCannotBeRead(t *testing.T) {
	for kind, spoil := range map[string]func(o *overview){
		v1.AttentionCertEnding:      func(o *overview) { o.put("ca.crt", "not a certificate") },
		v1.AttentionCRLEnding:       func(o *overview) { os.Remove(o.path("crl.pem")) },
		v1.AttentionSettingsPending: func(o *overview) { o.answer = "" },
		v1.AttentionJobFailed: func(o *overview) {
			if err := os.WriteFile(filepath.Join(o.Jobs.Dir, strings.Repeat("0", 32)+".json"), []byte("{"), 0o600); err != nil {
				o.t.Fatal(err)
			}
		},
		v1.AttentionListStale: func(o *overview) { o.put("ru.info", "date yesterday\n") },
		v1.AttentionUserExpiring: func(o *overview) {
			if err := os.WriteFile(filepath.Join(o.Host.Users.Dir, o.omid+".json"), []byte("{"), 0o600); err != nil {
				o.t.Fatal(err)
			}
		},
		v1.AttentionUserVolume: func(o *overview) {
			o.volume(o.omid, omidProfile, 1000)
			if err := os.WriteFile(filepath.Join(o.Host.Users.UsageDir(), o.omid+".json"), []byte("{"), 0o600); err != nil {
				o.t.Fatal(err)
			}
		},
	} {
		t.Run(kind, func(t *testing.T) {
			o := newOverview(t)
			o.job("backup.now", o.fail)
			o.cert("server.crt", aDay, 5*aDay)
			o.crl(aDay)
			o.put("config", "BLOCK_COUNTRIES=ir ru\n")
			o.put("ru.info", "date "+o.now.UTC().Format(time.DateOnly)+"\n")
			o.answer = waits(strings.Repeat("e", 32), o.now.Unix()+60)
			o.days(o.sara, aDay)
			spoil(o)
			got := o.attention()
			unread := []string{kind}
			if kind == v1.AttentionUserExpiring {
				// Of a user whose own file cannot be read nobody knows the volume either.
				unread = append(unread, v1.AttentionUserVolume)
			}
			if !slices.Equal(got.Unread, unread) {
				t.Errorf("unread: %v", got.Unread)
			}
			kinds := map[string]bool{}
			for _, item := range got.Items {
				kinds[item.Kind] = true
			}
			// A certificate, a list and a user that can be read are there, although another of the kind cannot.
			want := 6
			if kind == v1.AttentionCRLEnding || kind == v1.AttentionSettingsPending || kind == v1.AttentionJobFailed {
				want = 5
			}
			if len(kinds) != want {
				t.Errorf("the kinds: %v", kinds)
			}
			if text, _ := json.Marshal(got); strings.Contains(string(text), "/") {
				t.Errorf("a path is in the answer: %s", text)
			}
		})
	}
}

// Without the settings file the default time holds: no user is hidden, and the answer says that more may be missing.
func TestAttentionWithoutTheSettingsFile(t *testing.T) {
	o := newOverview(t)
	if err := os.Remove(o.path("config")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(o.path("config"), 0o700); err != nil {
		t.Fatal(err)
	}
	ends := o.days(o.sara, 3*aDay)
	o.days(o.omid, 3*aDay+time.Second)
	got := o.attention()
	want := v1.AttentionItem{Kind: v1.AttentionUserExpiring, Object: o.sara, Name: "Sara", Time: ends}
	if len(got.Items) != 1 || got.Items[0] != want {
		t.Errorf("the items: %+v", got.Items)
	}
	if !slices.Equal(got.Unread, []string{v1.AttentionListStale, v1.AttentionUserExpiring, v1.AttentionUserVolume}) {
		t.Errorf("unread: %v", got.Unread)
	}
}

func TestTheMapOfTheAddresses(t *testing.T) {
	o := newOverview(t)
	var got v1.Addresses
	result(t, o.as(o.owner, "overview.addresses", `{}`), &got)
	if len(got.Networks) != 1 || got.Networks[0].Engine != v1.EngineOpenVPN || *got.Networks[0].Free != 252 {
		t.Fatalf("%+v", got)
	}
	if a := got.Networks[0].Addresses[13]; a != (v1.Address{Address: "10.8.0.14", State: v1.AddressConnected, User: o.sara, Profile: saraProfile}) {
		t.Errorf("Sara's address: %+v", a)
	}
	o.engine.silent = errors.New("down")
	result(t, o.as(o.owner, "overview.addresses", `{}`), &got)
	if got.Networks[0].Free != nil || len(got.Networks[0].Addresses) != 0 {
		t.Errorf("an engine that cannot say: %+v", got)
	}
	if len(o.asked) != 0 {
		t.Errorf("darban was asked %v", o.asked)
	}
}

func TestHealthInAFewWords(t *testing.T) {
	doc := func(checks, network, rest string) string {
		return `{"version":1,"kind":"status","generated":5,"ok":true,"counts":{"ok":0,"warn":0,"bad":0,"info":0},"checks":[` + checks +
			`],"vpn_network":` + network + `,"restore":null` + rest + `}`
	}
	o := newOverview(t)
	read := func() v1.Health {
		t.Helper()
		var got v1.Health
		result(t, o.as(o.owner, "overview.health", `{}`), &got)
		return got
	}
	o.answer = doc(`{"group":"OpenVPN","level":"ok","text":"x"},{"group":"Certificates","level":"info","text":"x"}`,
		`{"cidr":"10.8.0.0/24","pool_size":253,"connected":2,"free":251}`,
		`,"engines":[{"engine":"openvpn","running":true}],"link_service":"idle"`)
	got := read()
	if got.State != v1.HealthOK || len(got.Problems) != 0 || got.LinkService != v1.LinksIdle || *got.Sessions != 2 ||
		!slices.Equal(got.Engines, []v1.EngineHealth{{Engine: "openvpn", Running: true}}) ||
		len(got.Networks) != 1 || got.Networks[0].Engine != "openvpn" || *got.Networks[0].Free != 251 {
		t.Errorf("a good server: %+v", got)
	}
	if len(o.asked) != 1 || !slices.Equal(o.asked[0], []string{"status", "--json"}) {
		t.Errorf("darban was asked %v, want status once", o.asked)
	}
	// The bad ones first, one entry for a group, with its worst level; a group this version does not know is not lost.
	o.answer = doc(`{"group":"Certificates","level":"warn","text":"/root/x"},{"group":"OpenVPN","level":"warn","text":"x"},`+
		`{"group":"OpenVPN","level":"bad","text":"x"},{"group":"Something new","level":"warn","text":"x"}`,
		`{"cidr":"10.8.0.0/24","pool_size":253,"connected":null,"free":null}`,
		`,"engines":[{"engine":"openvpn","running":false}],"link_service":"failing"`)
	got = read()
	if got.State != v1.HealthBad || got.Sessions != nil || got.Networks[0].Free != nil || got.Engines[0].Running || got.LinkService != v1.LinksFailing ||
		!slices.Equal(got.Problems, []v1.HealthProblem{{Code: v1.ProblemEngine, Level: v1.HealthBad},
			{Code: v1.ProblemCertificates, Level: v1.HealthWarn}, {Code: v1.ProblemOther, Level: v1.HealthWarn}}) {
		t.Errorf("a server with problems: %+v", got)
	}
	o.answer = strings.Replace(doc(``, `null`, ``), `"restore":null`, `"restore":{"id":"2026120100004221734","state":"open","created":0}`, 1)
	got = read()
	if got.State != v1.HealthBad || !slices.Equal(got.Problems, []v1.HealthProblem{{Code: v1.ProblemRestore, Level: v1.HealthBad}}) ||
		len(got.Networks) != 0 || got.Sessions != nil || got.LinkService != v1.LinksUnknown {
		t.Errorf("an unfinished restore: %+v", got)
	}
	o.answer = ""
	if resp := o.as(o.owner, "overview.health", `{}`); resp.Status != v1.StatusFailed {
		t.Errorf("no answer of darban: %+v", resp)
	}
}

// The groups are named in lib/darban/health.sh: one renamed or added there needs its code here.
func TestEveryGroupOfTheChecksHasACode(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "lib", "darban", "health.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var groups []string
	for _, m := range regexp.MustCompile(`(?m)^ *group '([^']+)'`).FindAllStringSubmatch(string(data), -1) {
		groups = append(groups, m[1])
		if problemCodes[m[1]] == "" {
			t.Errorf("the group %q has no code", m[1])
		}
	}
	if len(groups) != len(problemCodes) {
		t.Errorf("health.sh has %d groups, problemCodes %d: %v", len(groups), len(problemCodes), groups)
	}
}

func TestWhoMayReadTheOverview(t *testing.T) {
	o := newOverview(t)
	o.days(o.sara, aDay)
	answers := map[string]string{"overview.addresses": "", "overview.attention": nothingWaits,
		"overview.health": `{"version":1,"kind":"status","generated":5,"ok":true,"counts":{"ok":0,"warn":0,"bad":0,"info":0},"checks":[],"vpn_network":null,"restore":null}`}
	viewer, all := o.add(identity.Viewer), o.service("Monitor", identity.ReachAll, identity.ScopeRead)
	for verb, answer := range answers {
		o.answer = answer
		for who, m := range map[string]member{"a viewer": viewer, "a service with the reach all": all} {
			resp := o.as(m, verb, `{}`)
			if resp.Status != v1.StatusOK {
				t.Errorf("%s of %s: %+v", verb, who, resp)
			}
			if verb == "overview.attention" && !strings.Contains(string(resp.Result), o.sara) {
				t.Errorf("%s does not see a user of another program: %s", who, resp.Result)
			}
		}
		asked := len(o.asked)
		if resp := o.as(o.mine, verb, `{}`); resp.Code != code(t, "program_not_allowed") || len(o.asked) != asked {
			t.Errorf("%s of a service with the reach own: %+v", verb, resp)
		}
	}
}

// keysOf are the paths of the keys of a JSON value, a list by those of all its members.
func keysOf(at string, v any, to map[string]bool) {
	switch v := v.(type) {
	case map[string]any:
		for k, inner := range v {
			to[at+k] = true
			keysOf(at+k+".", inner, to)
		}
	case []any:
		for _, inner := range v {
			keysOf(at, inner, to)
		}
	}
}

// The real answers have the keys of the examples, and of no key but the names of the engines does OpenVPN speak.
func TestTheOverviewMatchesTheExamples(t *testing.T) {
	o := newOverview(t)
	o.days(o.sara, aDay)
	o.job("backup.now", o.fail)
	for verb, answer := range map[string]string{"overview.addresses": "", "overview.attention": nothingWaits,
		"overview.health": `{"version":1,"kind":"status","generated":5,"ok":true,"counts":{"ok":0,"warn":1,"bad":0,"info":0},` +
			`"checks":[{"group":"Certificates","level":"warn","text":"x"}],"vpn_network":{"cidr":"10.8.0.0/24","pool_size":253,"connected":9,"free":244},` +
			`"restore":null,"engines":[{"engine":"openvpn","running":true}],"link_service":"idle"}`} {
		o.answer = answer
		resp := o.as(o.owner, verb, `{}`)
		if resp.Status != v1.StatusOK {
			t.Errorf("%s: %+v", verb, resp)
			continue
		}
		got, want := map[string]bool{}, map[string]bool{}
		for raw, keys := range map[string]map[string]bool{string(resp.Result): got, string(readExample(t, verb).Response.Result): want} {
			var v any
			if err := json.Unmarshal([]byte(raw), &v); err != nil {
				t.Fatal(err)
			}
			keysOf("", v, keys)
		}
		for k := range want {
			if !got[k] {
				t.Errorf("%s: the example has %q, the answer does not: %s", verb, k, resp.Result)
			}
		}
		for k := range got {
			if !want[k] {
				t.Errorf("%s: the answer has %q, the example does not", verb, k)
			}
			if strings.Contains(k, "openvpn") {
				t.Errorf("%s: the field %q is OpenVPN's only", verb, k)
			}
		}
	}
}

var _ node.Engine = (*engine)(nil)
