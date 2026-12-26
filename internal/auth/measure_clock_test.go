package auth

import (
	"errors"
	"testing"
	"time"
)

func TestMeasureClock(t *testing.T) {
	kind := func(err error) string {
		if errors.Is(err, ErrSession) {
			return "no session"
		}
		if err == nil {
			return "ok"
		}
		return "OTHER: " + err.Error()
	}
	for _, back := range []time.Duration{time.Minute, time.Hour, 24 * time.Hour} {
		f := newFixture(t)
		g := f.owner(t)
		u := use(g, Local, home)
		right := f.now
		f.wait(-back)
		_, err := f.Session(u)
		t.Logf("JUST OPENED, clock back %v: use %s", back, kind(err))
		_, err = f.List(u)
		t.Logf("  list %s", kind(err))
		t.Logf("  logout %s", kind(f.Logout(u)))
		g2, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home})
		t.Logf("  a new sign-in %s", kind(err))
		if err == nil {
			_, err = f.Session(use(g2, Local, home))
			t.Logf("  its session %s", kind(err))
		}
		_, err = f.Session(u)
		t.Logf("  the old session still %s", kind(err))
		f.now = right
		_, err = f.Session(u)
		t.Logf("  once the clock reached the opening: %s", kind(err))
		t.Logf("  revoke of the person's sessions: %s", kind(f.sessions().Revoke(g.Person)))
	}
	// A session used for 20 minutes, the clock back by 10: between its opening and its last use.
	f := newFixture(t)
	u := use(f.owner(t), Local, home)
	f.wait(20 * time.Minute)
	_, _ = f.Session(u)
	f.wait(-10 * time.Minute)
	_, err := f.Session(u)
	t.Logf("OPEN FOR 20 MIN, clock back 10 min: %s", kind(err))
	// Forward, then right again: a session from before, and one opened in between.
	f = newFixture(t)
	g := f.owner(t)
	f.wait(time.Hour)
	_, err = f.Session(use(g, Local, home))
	t.Logf("CLOCK AHEAD 1 h: the session from before: %s", kind(err))
	g2, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home})
	t.Logf("  a new sign-in %s", kind(err))
	f.wait(-time.Hour)
	_, err = f.Session(use(g, Local, home))
	t.Logf("  clock right again: the first session %s", kind(err))
	_, err = f.Session(use(g2, Local, home))
	t.Logf("  the one opened in between %s", kind(err))
	f.wait(89 * time.Minute)
	_, err = f.Session(use(g2, Local, home))
	t.Logf("  and 89 minutes later, never used meanwhile: %s", kind(err))
}
