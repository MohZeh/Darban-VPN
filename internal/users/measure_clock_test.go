package users

import "testing"

func TestMeasureClock(t *testing.T) {
	for _, jump := range []int64{3600, 3 * day, 40 * day, 400 * day} {
		l := newLimited(t)
		real := l.store.now()
		l.at(real + jump)
		got := l.connected(t, l.seen(l.one, 0, 0))
		l.at(real)
		u := l.read(t)
		t.Logf("FIRST CONNECTION, clock ahead %d s: started %+d s from the real time, ends %d s later than right, state %s, recorded %d",
			jump, u.Started-real, u.Ends-(real+30*day), l.store.TimeState(u), len(got))
		l.at(real + 60)
		again := l.connected(t, l.seen(l.one, 0, 0))
		l.at(real + 60 + jump)
		later := l.connected(t, l.seen(l.two, 0, 0))
		t.Logf("  a later connection changes it: %d; once the time passed the start: %d; started still %+d s", len(again), len(later), l.read(t).Started-real)
	}
	for _, jump := range []int64{3600, 3 * day, 400 * day} {
		l := newLimited(t)
		real := l.store.now()
		l.change(t, func(u *User) { u.Started = real - 28*day })
		version := l.read(t).Version
		say := func(when string) {
			limits, err := l.store.Limits(Refusals{})
			if err != nil {
				t.Fatal(err)
			}
			u := l.read(t)
			t.Logf("TWO DAYS LEFT, jump %d s, %s: refused %d, state %s, started %+d s, written again %v", jump, when, len(limits.Denied), l.store.TimeState(u), u.Started-real, u.Version != version)
		}
		say("before")
		l.at(real + jump)
		say("clock ahead")
		l.at(real)
		say("clock right again")
	}
	// The clock is behind at the first connection, then right.
	for _, jump := range []int64{3600, 3 * day} {
		l := newLimited(t)
		real := l.store.now()
		l.at(real - jump)
		l.connected(t, l.seen(l.one, 0, 0))
		l.at(real)
		t.Logf("FIRST CONNECTION, clock behind %d s: started %+d s, made %+d s", jump, l.read(t).Started-real, l.read(t).Created-real)
	}
}
