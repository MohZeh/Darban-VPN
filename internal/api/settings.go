package api

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/clijson"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/settings"
)

// The verbs of G17 (#124): every setting through the machine interface. settings.get reads the files through the
// one schema of internal/settings. A change is never made here: settings.set runs "darban settings set", which runs
// the act_ function of each setting's menu screen under the CA lock, and a setting of group 3 goes only through
// settings.plan, settings.apply and settings.confirm, which run "darban settings plan|apply|confirm" (G16,
// docs/design/plan-apply-confirm.md). dns.refresh, geo.refresh and cert.get start a job outside the connection's service
// (darban job start, G15). No field of a request carries the state of the server: a plan and a change read it under
// the lock, every time.
func init() {
	for name, h := range map[string]Handler{
		"settings.get":     settingsGet,
		"settings.set":     settingsSet,
		"settings.plan":    settingsPlan,
		"settings.apply":   settingsApply,
		"settings.confirm": settingsConfirm,
		"settings.pending": settingsPending,
		"dns.lists":        dnsLists,
		"dns.refresh":      dnsRefresh,
		"geo.refresh":      geoRefresh,
		"cert.get":         certGet,
	} {
		handlers[name] = h
	}
}

// The files of the settings on this server, by default.
const (
	DefaultConfig    = "/etc/darban/config"
	DefaultAddress   = "/etc/darban/domain"
	DefaultEndpoints = "/etc/darban/endpoints"
	DefaultGeo       = "/etc/darban/geo"
)

// planKeys are the keys of darban settings plan that are not in the schema under their own name: port, the one
// listener of a server on one protocol, and restart.
var planKeys = map[string]func(string) error{
	"port": func(v string) error {
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 65535 || len(v) > 5 {
			return errors.New("port is a whole number from 1 to 65535")
		}
		return nil
	},
	"restart": func(v string) error {
		if v != "yes" {
			return errors.New("restart takes yes")
		}
		return nil
	},
}

// words are the changes of a request as darban's KEY=VALUE words, each key once and of the group wanted, each
// value checked by the schema first: a list as its items separated by one space.
func words(changes []v1.SettingValue, group int) ([]string, []string, error) {
	if len(changes) == 0 {
		return nil, nil, fmt.Errorf("%w: no setting to change", identity.ErrInvalid)
	}
	var out, keys []string
	for _, c := range changes {
		if slices.Contains(keys, c.Key) {
			return nil, nil, fmt.Errorf("%w: %s comes twice", identity.ErrInvalid, c.Key)
		}
		keys = append(keys, c.Key)
		value := c.Value
		k, known := settings.Find(c.Key)
		switch {
		case known && (k.Hidden || k.Name != c.Key):
			return nil, nil, fmt.Errorf("%w: %s is not a setting of the interface", identity.ErrInvalid, c.Key)
		case known && k.Group != group && group == v1.GroupAtOnce:
			return nil, nil, fmt.Errorf("%w: %s is changed with a plan (settings.plan)", identity.ErrInvalid, c.Key)
		case known && k.Group != group:
			return nil, nil, fmt.Errorf("%w: %s applies at once (settings.set)", identity.ErrInvalid, c.Key)
		case known && k.Kind == settings.KindList:
			if c.Value != "" {
				return nil, nil, fmt.Errorf("%w: %s is a list: send its values", identity.ErrInvalid, c.Key)
			}
			value = strings.Join(c.Values, " ")
		case known:
			if c.Values != nil {
				return nil, nil, fmt.Errorf("%w: %s is one value", identity.ErrInvalid, c.Key)
			}
		case group == v1.GroupConfirm && planKeys[c.Key] != nil:
			if c.Values != nil {
				return nil, nil, fmt.Errorf("%w: %s is one value", identity.ErrInvalid, c.Key)
			}
			if err := planKeys[c.Key](value); err != nil {
				return nil, nil, fmt.Errorf("%w: %v", identity.ErrInvalid, err)
			}
		default:
			return nil, nil, fmt.Errorf("%w: no setting is named %q", identity.ErrInvalid, c.Key)
		}
		if known {
			check := value
			// 0 is the default of client_days and tcp_mss, as their screens take it.
			if (k.Name == "client_days" || k.Name == "tcp_mss") && value == "0" {
				check = ""
			}
			if err := k.Check(check); err != nil {
				return nil, nil, fmt.Errorf("%w: %v", identity.ErrInvalid, err)
			}
		}
		out = append(out, c.Key+"="+value)
	}
	return out, keys, nil
}

// settingsGet is the verb settings.get: every setting with its value now, its group, whether OpenVPN restarts, its
// rule and its scope, and the endpoint list of G4, read-only. All of it is read from the files here, but link_cert: which
// certificate the link page has, and which of its sources can be chosen now, is darban settings certs to say, by the
// checks of the menu. When that does not answer, the other settings still do.
func settingsGet(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	out, err := settings.Get(h.Settings)
	if err != nil {
		return Outcome{}, fmt.Errorf("%w: %v", ErrInternal, err)
	}
	if records, err := h.ask("settings", "certs"); err == nil {
		linkCert(out, records)
	}
	return Outcome{Result: out}, nil
}

// linkCert fills link_cert from the records of darban settings certs.
func linkCert(all *v1.Settings, records []clijson.Record) {
	i := slices.IndexFunc(all.Settings, func(s v1.Setting) bool { return s.Key == "link_cert" })
	if i < 0 {
		return
	}
	for _, r := range records {
		switch r.Kind {
		case "link_cert":
			all.Settings[i].Value = dash(field(r, "source"))
		case "cert_source":
			all.Settings[i].Sources = append(all.Settings[i].Sources, v1.SettingSource{Value: field(r, "source"),
				Available: field(r, "available") == "yes", Reason: dash(field(r, "reason"))})
		}
	}
}

// settingsSet is the verb settings.set: the settings of group 2, through darban settings set; a key of group 3 is
// refused before anything runs. The result is each setting it changed, as the files hold it after.
func settingsSet(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	pairs, keys, err := words(c.Params.(*v1.SettingsSetParams).Changes, v1.GroupAtOnce)
	if err != nil {
		return Outcome{}, err
	}
	partial, _, err := h.darban("settings", "set", nil, pairs...)
	if err != nil {
		return Outcome{Target: strings.Join(keys, " ")}, err
	}
	out := &v1.Settings{Settings: []v1.Setting{}}
	all, err := settings.Get(h.Settings)
	if err != nil {
		// They are changed all the same.
		return Outcome{Result: out, Target: strings.Join(keys, " "), Partial: unread(partial, "-",
			"it was done, but the settings could not be read afterwards: read them with settings.get")}, nil
	}
	for _, st := range all.Settings {
		if slices.Contains(keys, st.Key) {
			out.Settings = append(out.Settings, st)
		}
	}
	return Outcome{Result: out, Partial: partial, Target: strings.Join(keys, " ")}, nil
}

// field is a field of a record, "" when it is null or missing.
func field(r clijson.Record, name string) string {
	if v := r.Fields[name]; v != nil {
		return *v
	}
	return ""
}

// dash is a value of a record, with "-" read as an empty one.
func dash(v string) string {
	if v == "-" {
		return ""
	}
	return v
}

// changes are the "change" records of a command, as lines of a plan; "-" is an empty value.
func changes(records []clijson.Record) []v1.SettingsChange {
	out := []v1.SettingsChange{}
	for _, r := range records {
		if r.Kind != "change" {
			continue
		}
		out = append(out, v1.SettingsChange{Where: field(r, "where"), Field: field(r, "field"), Old: dash(field(r, "old")),
			New: dash(field(r, "new"))})
	}
	return out
}

func number(text string) (int64, error) {
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %q is not a number", ErrInternal, text)
	}
	return n, nil
}

// settingsPlan is the verb settings.plan: darban settings plan, the new values only; the old ones are the core's
// to read, under the lock. A plan changes nothing of the server, and ends by itself, so one whose answer is not whole
// is failed, and a retry makes another.
func settingsPlan(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	pairs, keys, err := words(c.Params.(*v1.SettingsPlanParams).Changes, v1.GroupConfirm)
	if err != nil {
		return Outcome{}, err
	}
	target := strings.Join(keys, " ")
	records, err := h.ask("settings", "plan", pairs...)
	if err != nil {
		return Outcome{Target: target}, err
	}
	for _, r := range records {
		if r.Kind != "plan" {
			continue
		}
		out := v1.SettingsPlan{Plan: field(r, "id"), Changes: changes(records), ResendProfiles: field(r, "resend_profiles") == "true",
			LinksMove: field(r, "links_move") == "true", CertMismatch: field(r, "cert_mismatch") == "true"}
		if out.Expires, err = number(field(r, "expires")); err != nil {
			return Outcome{Target: target}, err
		}
		if cut := r.Fields["sessions_cut"]; cut != nil && *cut != "-" {
			n, err := number(*cut)
			if err != nil {
				return Outcome{Target: target}, err
			}
			k := int(n)
			out.SessionsCut = &k
		}
		if open := r.Fields["links_open"]; open != nil {
			n, err := number(*open)
			if err != nil {
				return Outcome{Target: target}, err
			}
			k := int(n)
			out.LinksOpen = &k
		}
		return Outcome{Result: &out, Target: out.Plan}, nil
	}
	return Outcome{Target: target}, fmt.Errorf("%w: darban settings plan gave no plan", ErrInternal)
}

// planRef is the plan a request names, 32 hexadecimal digits.
func planRef(c *Call) (string, error) {
	plan := c.Params.(*v1.SettingsPlanRef).Plan
	if len(plan) != 32 || strings.Trim(plan, "0123456789abcdef") != "" {
		return "", fmt.Errorf("%w: a plan is 32 hexadecimal digits", identity.ErrInvalid)
	}
	return plan, nil
}

// settingsApply is the verb settings.apply: the plan in place, with the timer that rolls it back without
// settings.confirm by the deadline. A rollback that did not finish is partial.
func settingsApply(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	plan, err := planRef(c)
	if err != nil {
		return Outcome{}, err
	}
	partial, records, err := h.darban("settings", "apply", nil, plan)
	if err != nil {
		return Outcome{Target: plan}, err
	}
	for _, r := range records {
		if r.Kind == "applied" {
			if deadline, err := number(field(r, "deadline")); err == nil {
				return Outcome{Result: &v1.Applied{Plan: plan, Deadline: deadline}, Partial: partial, Target: plan}, nil
			}
		}
	}
	if len(partial) == 0 {
		partial = unread(nil, plan, "it was done, but the deadline of its confirmation is not known: see settings.pending")
	}
	return Outcome{Result: &v1.Applied{Plan: plan}, Partial: partial, Target: plan}, nil
}

// settingsConfirm is the verb settings.confirm: a person keeps the change. Only a person sends it: nothing here
// confirms by itself.
func settingsConfirm(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	plan, err := planRef(c)
	if err != nil {
		return Outcome{}, err
	}
	partial, _, err := h.darban("settings", "confirm", nil, plan)
	if err != nil {
		return Outcome{Target: plan}, err
	}
	return Outcome{Result: &v1.Done{}, Partial: partial, Target: plan}, nil
}

// settingsPending is the verb settings.pending: the change that waits for its confirmation, or null.
func settingsPending(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p, err := h.pending()
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Result: &v1.SettingsPending{Pending: p}}, nil
}

// pending is the change of settings that waits for its confirmation, from darban settings pending; nil when none does.
func (h *Host) pending() (*v1.Pending, error) {
	records, err := h.ask("settings", "pending")
	if err != nil {
		return nil, err
	}
	var out *v1.Pending
	for _, r := range records {
		if r.Kind != "waiting" {
			continue
		}
		p := v1.Pending{Plan: field(r, "plan"), Changes: changes(records), LinksMove: field(r, "links_move") == "true"}
		if p.Deadline, err = number(field(r, "deadline")); err != nil {
			return nil, err
		}
		left, err := number(field(r, "left"))
		if err != nil {
			return nil, err
		}
		p.Left = int(left)
		out = &p
	}
	return out, nil
}

// dnsLists is the verb dns.lists: each name list, its size and its last refresh.
func dnsLists(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	out, err := settings.NameLists(h.Geo, h.Settings.Config)
	if err != nil {
		return Outcome{}, fmt.Errorf("%w: %v", ErrInternal, err)
	}
	return Outcome{Result: out}, nil
}

// startJob starts a job of darban job start, outside the connection's service (systemd-run, G15), and answers its ID.
// A job that may have started without an answer is partial, never failed. args are the arguments of the kind.
func (h *Host) startJob(c *Call, kind string, args ...string) (Outcome, error) {
	// Who the check accepted, and the install it was accepted under: options before "--", where no word of a request
	// can stand.
	opts := []string{"--actor", jobActor(c.Request)}
	if c.Gen != "" {
		opts = append(opts, "--gen", c.Gen)
	}
	partial, records, err := h.darban("job", "start", opts, append([]string{kind}, args...)...)
	if err != nil {
		return Outcome{Target: kind}, err
	}
	for _, r := range records {
		if r.Kind == "job" && field(r, "id") != "" {
			return Outcome{Result: &v1.JobRef{Job: field(r, "id")}, Partial: partial, Target: field(r, "id")}, nil
		}
	}
	return Outcome{Result: &v1.JobRef{}, Target: kind,
		Partial: unread(partial, kind, "the job was started, but its ID is not known: see jobs.list")}, nil
}

// jobActor is who asks, as a job keeps it: the person, the service, or root.
func jobActor(r identity.Request) string {
	switch r.Channel {
	case identity.ByPerson:
		return "person:" + r.Actor.Person
	case identity.ByProgram:
		return "program:" + r.Actor.Program
	}
	return "root"
}

// dnsRefresh is the verb dns.refresh: a job that makes each name list that is on again (act_update_name_lists). It
// refreshes every list that is on, so a request names none.
func dnsRefresh(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	if len(c.Params.(*v1.DNSRefreshParams).Lists) > 0 {
		return Outcome{}, fmt.Errorf("%w: dns.refresh makes every list that is on again; name none", identity.ErrInvalid)
	}
	return h.startJob(c, "dns.refresh")
}

// certGet is the verb cert.get: a job that gets this tool's Let's Encrypt certificate for the server address, or renews
// it when it is due, and keeps it in its own folder. It changes nothing the links use: link_cert=letsencrypt, planned,
// applied and confirmed, puts it in use. The job ends at once, with no request, when a good one is there.
func certGet(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	return h.startJob(c, "cert.get")
}

// geoRefresh is the verb geo.refresh: a job that downloads the list of each blocked country again.
func geoRefresh(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	return h.startJob(c, "geo.refresh")
}
