package api

import (
	"cmp"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/certcheck"
	"github.com/MohZeh/Darban-VPN/v2/internal/jobs"
	"github.com/MohZeh/Darban-VPN/v2/internal/settings"
)

// The overview (G22): what any dashboard shows at a glance, of the whole server. The three verbs change nothing, take no CA
// lock and read each source once. overview.addresses asks the engine who is connected and starts no process;
// overview.attention reads files, and starts one: darban settings pending; overview.health is one darban status --json, so
// it costs what the verb status does.
func init() {
	handlers["overview.addresses"] = overviewAddresses
	handlers["overview.attention"] = overviewAttention
	handlers["overview.health"] = overviewHealth
}

// The times before an end at which darban status warns: EXPIRY_WARN_DAYS (lib/darban/paths.sh), counted in whole days as
// check_expiry does, and act_health's of the CRL. Those of a user are the settings
// user_ending_days and user_volume_percent.
const (
	warnDays    = 30
	warnCRLDays = 7
)

// overviewAddresses is the verb overview.addresses: the map of each VPN network. The engine that cannot say who is connected
// is told by a network whose free is null, not by a refusal.
func overviewAddresses(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	out, err := h.Node.Addresses(func(profiles []string) map[string]string {
		// Without the users' store the addresses are still held, by profiles whose user is not known.
		users, _ := h.Users.Holders(profiles)
		return users
	})
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Result: &out}, nil
}

// attention gathers the items of overview.attention, each with how urgent it is.
type attention struct {
	now    int64
	items  []urgentItem
	unread []string
}

type urgentItem struct {
	v1.AttentionItem
	rank  int
	order int64
}

// The ranks of the items, the most urgent first. Those of the whole server come before those of one user: there are few of
// them, so the bound never leaves one out for a user.
const (
	rankEnded   = iota // the CRL, the CA or the server's certificate has ended: nobody connects
	rankPending        // a change is rolled back within minutes
	rankEnding
	rankJob
	rankList
	rankUser
	rankUserVolume // the fullest first
	rankUserUsedUp // refused already, as the next
	rankUserEnded  // the latest first
)

// add adds an item; of one rank, the lower order comes first.
func (a *attention) add(rank int, order int64, item v1.AttentionItem) {
	a.items = append(a.items, urgentItem{item, rank, order})
}

// failed says that something of kind could not be read. The error itself may hold a path, so it is not in the answer.
func (a *attention) failed(kind string, err error) {
	if err != nil && !slices.Contains(a.unread, kind) {
		a.unread = append(a.unread, kind)
	}
}

// ending adds what ends at until, as an item of kind.
func (a *attention) ending(kind, object string, until time.Time, stopsAll bool) {
	item := v1.AttentionItem{Kind: kind, Object: object, Time: until.Unix(), Ended: until.Unix() <= a.now}
	rank := rankEnding
	if item.Ended && stopsAll {
		rank = rankEnded
	}
	a.add(rank, item.Time, item)
}

// result is the answer: the items in order, at most v1.AttentionMax.
func (a *attention) result() *v1.Attention {
	slices.SortStableFunc(a.items, func(x, y urgentItem) int {
		return cmp.Or(cmp.Compare(x.rank, y.rank), cmp.Compare(x.order, y.order), strings.Compare(x.Object, y.Object))
	})
	slices.Sort(a.unread)
	out := &v1.Attention{Items: []v1.AttentionItem{}, Unread: append([]string{}, a.unread...)}
	for _, item := range a.items[:min(len(a.items), v1.AttentionMax)] {
		out.Items = append(out.Items, item.AttentionItem)
	}
	out.More = len(a.items) - len(out.Items)
	return out
}

// overviewAttention is the verb overview.attention: what needs a person, each source on its own, so one that cannot be read
// hides no other.
func overviewAttention(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	a := &attention{now: s.now().Unix()}
	a.credentials(h)
	if p, err := h.pending(); err != nil {
		a.failed(v1.AttentionSettingsPending, err)
	} else if p != nil {
		a.add(rankPending, p.Deadline, v1.AttentionItem{Kind: v1.AttentionSettingsPending, Object: p.Plan, Time: p.Deadline})
	}
	list, err := s.Jobs.List("", 0)
	a.failed(v1.AttentionJobFailed, err)
	a.jobs(list)
	// The settings, read once, say which lists are in use and from when a user needs attention. Without them no list can be
	// judged, and the users are still there, by the default: one that a longer time would show may be missing.
	cfg, err := settings.Config(h.Settings.Config)
	a.failed(v1.AttentionListStale, err)
	a.failed(v1.AttentionUserExpiring, err)
	a.failed(v1.AttentionUserVolume, err)
	stale, err := settings.StaleLists(h.Geo, cfg, a.now)
	a.failed(v1.AttentionListStale, err)
	for _, l := range stale {
		a.add(rankList, l.Refreshed, v1.AttentionItem{Kind: v1.AttentionListStale, Object: l.ID, Time: l.Refreshed})
	}
	need, err := h.Users.Needing(c.Request, a.now, settings.UserEndingDays(cfg), settings.UserVolumePercent(cfg))
	if err == nil && need.Unread > 0 {
		err = errors.New("a file of the users cannot be read")
	}
	a.failed(v1.AttentionUserExpiring, err)
	if err == nil && need.UnreadUsage > 0 {
		err = errors.New("a file of the usage cannot be read")
	}
	a.failed(v1.AttentionUserVolume, err)
	for _, e := range need.Ending {
		item := v1.AttentionItem{Kind: v1.AttentionUserExpiring, Object: e.ID, Name: e.Name, Time: e.Ends, Ended: e.Ends <= a.now}
		if item.Ended {
			a.add(rankUserEnded, -e.Ends, item)
		} else {
			a.add(rankUser, e.Ends, item)
		}
	}
	for _, f := range need.Filling {
		item := v1.AttentionItem{Kind: v1.AttentionUserVolume, Object: f.ID, Name: f.Name, Time: f.Resets, Ended: f.Part == 1000}
		if item.Ended {
			a.add(rankUserUsedUp, 0, item)
		} else {
			a.add(rankUserVolume, int64(-f.Part), item)
		}
	}
	return Outcome{Result: a.result()}, nil
}

// credentials looks at the CRL and the certificates, with the limits of darban status. That of the links is due when a third
// of its life is left, as certbot and acme.sh count it (le_cert_present): the days before an end that suit the CA are the
// whole life of one from Let's Encrypt. One made on this server is made again when a link needs it, so nobody has to act.
func (a *attention) credentials(h *Host) {
	near := func(object string, life certcheck.Life, err error) {
		if err != nil {
			a.failed(v1.AttentionCertEnding, err)
		} else if (life.Until.Unix()-a.now)/86400 <= warnDays {
			a.ending(v1.AttentionCertEnding, object, life.Until, true)
		}
	}
	ca, err := certcheck.LifeOfFile(h.CA)
	near(v1.CertificateCA, ca, err)
	if e, ok := h.Node.Engine.(interface {
		ServerCert() ([]byte, error)
		CRL() (string, error)
	}); ok {
		var life certcheck.Life
		pem, err := e.ServerCert()
		if err == nil {
			life, err = certcheck.LifeOf(pem)
		}
		near(v1.CertificateServer, life, err)
		var next time.Time
		file, err := e.CRL()
		if err == nil {
			next, err = certcheck.CRLEnd(file, h.CA)
		}
		if err != nil {
			a.failed(v1.AttentionCRLEnding, err)
		} else if !next.IsZero() && next.Unix()-a.now < warnCRLDays*86400 {
			a.ending(v1.AttentionCRLEnding, "", next, true)
		}
	}
	links, err := certcheck.LifeOfFile(h.LinkCert)
	switch {
	case errors.Is(err, fs.ErrNotExist): // no link was ever made
	case err != nil:
		a.failed(v1.AttentionCertEnding, err)
	case !links.SelfIssued && links.Until.Unix()-a.now <= int64(links.Until.Sub(links.From)/time.Second)/3:
		a.ending(v1.AttentionCertEnding, v1.CertificateLinks, links.Until, false)
	}
}

// jobs adds the last job that ended of each kind, when it did not do all of its work. list is the latest first. The jobs of
// one area count as one kind: a restore that failed is settled by restore.resume or restore.rollback, and an update by
// update.rollback.
func (a *attention) jobs(list []jobs.Job) {
	seen := map[string]bool{}
	for _, j := range list {
		area, _, _ := strings.Cut(j.Kind, ".")
		if j.Live() || seen[area] {
			continue
		}
		seen[area] = true
		if j.State != jobs.Done {
			a.add(rankJob, -j.Ended, v1.AttentionItem{Kind: v1.AttentionJobFailed, Object: j.ID, Name: j.Kind, Time: j.Ended})
		}
	}
}

// problemCodes are the groups of the checks of act_health (lib/darban/health.sh), whose names are for a person, as the codes
// of overview.health. TestEveryGroupOfTheChecksHasACode compares them with that file.
var problemCodes = map[string]string{
	"Server":               v1.ProblemServer,
	"OpenVPN":              v1.ProblemEngine,
	"Certificates":         v1.ProblemCertificates,
	"Revocation (CRL)":     v1.ProblemCRL,
	"Network (read-only)":  v1.ProblemNetwork,
	"Temporary links":      v1.ProblemLinks,
	"Connection events":    v1.ProblemEvents,
	"Backup of the CA":     v1.ProblemBackup,
	"Programs":             v1.ProblemPrograms,
	"Profiles & downloads": v1.ProblemProfiles,
}

// overviewHealth is the verb overview.health: darban status --json in a few words. The text of a check stays in status.
func overviewHealth(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	doc, err := h.statusDoc()
	if err != nil {
		return Outcome{}, err
	}
	out := &v1.Health{State: v1.HealthOK, Problems: []v1.HealthProblem{}, Engines: []v1.EngineHealth{},
		Networks: []v1.NetworkFree{}, LinkService: cmp.Or(doc.LinkService, v1.LinksUnknown)}
	at := map[string]int{}
	problem := func(code, level string) {
		i, there := at[code]
		switch {
		case !there:
			at[code] = len(out.Problems)
			out.Problems = append(out.Problems, v1.HealthProblem{Code: code, Level: level})
		case level == v1.HealthBad:
			out.Problems[i].Level = level
		}
	}
	if doc.Restore != nil {
		problem(v1.ProblemRestore, v1.HealthBad)
	}
	for _, check := range doc.Checks {
		if check.Level == v1.HealthWarn || check.Level == v1.HealthBad {
			problem(cmp.Or(problemCodes[check.Group], v1.ProblemOther), check.Level)
		}
	}
	// "bad" is before "warn"; of one level, the order of the checks stays.
	slices.SortStableFunc(out.Problems, func(x, y v1.HealthProblem) int { return strings.Compare(x.Level, y.Level) })
	if len(out.Problems) > 0 {
		out.State = out.Problems[0].Level
	}
	for _, e := range doc.Engines {
		out.Engines = append(out.Engines, v1.EngineHealth(e))
	}
	if n := doc.Network; n != nil {
		out.Networks = append(out.Networks, v1.NetworkFree{Engine: h.Node.Engine.Name(), CIDR: n.CIDR, Free: n.Free})
		out.Sessions = n.Connected
	}
	return Outcome{Result: out}, nil
}
