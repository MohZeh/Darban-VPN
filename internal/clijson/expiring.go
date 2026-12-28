package clijson

import (
	"fmt"
	"io"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/caindex"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// ExpiringDoc is darban expiring --json: what ends within Days days, or has ended, soonest first.
type ExpiringDoc struct {
	Version   int    `json:"version"`
	Kind      string `json:"kind"` // "expiring"
	Generated int64  `json:"generated"`
	Days      int    `json:"days"`
	// Certificates are the valid certificates that end within Days days.
	Certificates []Certificate `json:"certificates"`
	// Users are the active users whose time limit, counted from its start, ends within Days days or has ended.
	Users []UserEnd `json:"users"`
}

// Certificate is a valid certificate that ends soon.
type Certificate struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Expires    int64  `json:"expires"`
	ExpiresDay string `json:"expires_day"`
	DaysLeft   int64  `json:"days_left"`
}

// UserEnd is a user whose time limit ends soon, or has ended.
type UserEnd struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Duration int    `json:"duration_days"`
	Ends     int64  `json:"ends"`
	EndsDay  string `json:"ends_day"`
	// DaysLeft is the whole days left, 0 for a limit that has ended; Ended says it has.
	DaysLeft int64 `json:"days_left"`
	Ended    bool  `json:"ended"`
}

// Expiring is the document of what ends within days days of o.Now.
func Expiring(idx *caindex.Index, o caindex.Options, ends []users.Ending, days int) ExpiringDoc {
	doc := ExpiringDoc{Version: Version, Kind: "expiring", Generated: o.Now, Days: days,
		Certificates: []Certificate{}, Users: []UserEnd{}}
	clients, _ := Clients(idx, o, caindex.TableOptions{})
	for _, c := range clients {
		if c.State == "valid" && c.DaysLeft != nil && *c.DaysLeft <= int64(days) {
			doc.Certificates = append(doc.Certificates, Certificate{ID: c.ID, Name: c.Name, Expires: *c.Expires,
				ExpiresDay: *c.ExpiresDay, DaysLeft: *c.DaysLeft})
		}
	}
	sortCertificates(doc.Certificates)
	for _, e := range ends {
		u := UserEnd{ID: e.ID, Name: e.Name, Duration: e.Duration, Ends: e.Ends, EndsDay: caindex.Day(e.Ends)}
		if e.Ends <= o.Now {
			u.Ended = true
		} else {
			u.DaysLeft = (e.Ends - o.Now) / 86400
		}
		doc.Users = append(doc.Users, u)
	}
	return doc
}

func sortCertificates(c []Certificate) {
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && (c[j].Expires < c[j-1].Expires || c[j].Expires == c[j-1].Expires && c[j].ID < c[j-1].ID); j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
}

// ExpiringJSON writes darban expiring --json.
func ExpiringJSON(w io.Writer, doc ExpiringDoc) error { return Write(w, doc) }

// ExpiringText writes darban expiring for a person: plain text, one line to a certificate or a user.
func ExpiringText(w io.Writer, doc ExpiringDoc) error {
	if len(doc.Certificates) == 0 && len(doc.Users) == 0 {
		_, err := fmt.Fprintf(w, "Nothing expires within %d days.\n", doc.Days)
		return err
	}
	var err error
	say := func(format string, args ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, args...)
		}
	}
	say("Expiring within %d days, as of %s:\n", doc.Days, time.Unix(doc.Generated, 0).UTC().Format("2006-01-02"))
	if len(doc.Certificates) > 0 {
		say("\nCertificates\n  %-32s  %-10s  %5s  %s\n", "CLIENT", "EXPIRES", "DAYS", "ID")
		for _, c := range doc.Certificates {
			say("  %-32s  %-10s  %5d  %s\n", c.Name, c.ExpiresDay, c.DaysLeft, c.ID)
		}
	}
	if len(doc.Users) > 0 {
		say("\nUsers with a time limit\n  %-32s  %-10s  %5s  %s\n", "USER", "ENDS", "DAYS", "ID")
		for _, u := range doc.Users {
			days := fmt.Sprint(u.DaysLeft)
			if u.Ended {
				days = "ended"
			}
			say("  %-32s  %-10s  %5s  %s\n", u.Name, u.EndsDay, days, u.ID)
		}
	}
	return err
}
