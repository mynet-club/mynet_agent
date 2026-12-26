package probecoord

import (
	"testing"
	"time"
)

func TestProbeScheduler(t *testing.T) {
	var s Scheduler
	a := Key{1, 2, 3}
	b := Key{1, 2, 4}
	now := time.Unix(10000, 0)
	const need = `{"epoch":"0123456789abcdef","need":[4,4]}`
	const ready = `{"epoch":"bbbbbbbbbbbbbbbb"}`
	check := func(n int) uint64 {
		t.Helper()
		tasks := s.Schedule(now, func(Key, time.Time) bool { return true })
		if len(tasks) != n {
			t.Fatal(tasks)
		}
		if n > 0 {
			return tasks[0].Ticket
		}
		return 0
	}
	s.Report(a, need, now)
	s.Report(Key{2, 2, 4}, ready, now)
	check(0)
	s.Report(b, ready, now)
	id := check(1)
	if check(1) != id {
		t.Fatal("duplicate")
	}
	s.Report(b, `{"epoch":"aaaaaaaaaaaaaaaa"}`, now)
	if s.Current(a, 4, id, now) {
		t.Fatal("stale ticket before publication")
	}
	if check(1) == id {
		t.Fatal("old network")
	}
	now = now.Add(81 * time.Second)
	check(0)
	now = now.Add(time.Minute)
	s.Report(a, need, now)
	s.Report(b, `{"epoch":"aaaaaaaaaaaaaaaa"}`, now)
	check(0)
	now = now.Add(time.Hour)
	s.Report(a, need, now)
	s.Report(b, ready, now)
	check(1)
	s.Report(a, `{"epoch":"0123456789abcdef","done":[4]}`, now)
	check(0)
}

func TestProbeQueueCapacity(t *testing.T) {
	var s Scheduler
	now := time.Unix(5000, 0)
	s.Report(Key{1, 1, 100}, `{"epoch":"0000000000000000"}`, now)
	for i := uint64(1); i <= 33; i++ {
		s.Report(Key{1, 1, i}, `{"epoch":"1111111111111111","need":[100]}`, now)
	}
	online := func(Key, time.Time) bool { return true }
	tasks := s.Schedule(now, online)
	if len(tasks) != 32 {
		t.Fatal(len(tasks))
	}
	ids := map[uint64]bool{}
	for _, task := range tasks {
		ids[task.Ticket] = true
	}
	next := s.Schedule(now.Add(time.Second), online)
	if len(next) != 32 {
		t.Fatal(len(next))
	}
	for _, task := range next {
		if !ids[task.Ticket] {
			t.Fatal("replaced an active job")
		}
	}
	s.Report(tasks[0].A, "", now)
	if len(s.Schedule(now.Add(2*time.Second), online)) != 32 {
		t.Fatal("queue slot not reused")
	}
}

func TestProbeNAT(t *testing.T) {
	now := time.Unix(100, 0)
	s := Scheduler{RequireNAT: true}
	for _, tc := range []struct {
		a, b string
		want uint64
	}{
		{"", "PUBLIC", relay}, {"UDP_BLOCKED", "CONE", relay}, {"SYM_RAND", "SYM_RAND", relay},
		{"PUBLIC", "SYM_SEQ", sendB}, {"SYM_RAND", "CONE", sendA},
		{"CONE", "SYM_SEQ", simultaneous}, {"SYM_SEQ", "SYM_SEQ", simultaneous},
	} {
		if got := s.mode(report{NAT: tc.a, NATUntil: 175}, report{NAT: tc.b, NATUntil: 175}, now); got != tc.want {
			t.Fatal(tc, got)
		}
	}
	a, b := Key{1, 2, 3}, Key{1, 2, 4}
	s.Report(a, `{"epoch":"aaaaaaaaaaaaaaaa","need":[4],"nat":"CONE","nat_until":130}`, now)
	s.Report(b, `{"epoch":"bbbbbbbbbbbbbbbb","nat":"SYM_RAND","nat_until":150}`, now)
	online := func(Key, time.Time) bool { return true }
	tasks := s.Schedule(now, online)
	if len(tasks) != 1 || tasks[0].Ticket&3 != sendB {
		t.Fatal(tasks)
	}
	if s.Current(a, 4, tasks[0].Ticket, time.Unix(130, 0)) {
		t.Fatal("expired evidence")
	}
	s.Report(a, `{"epoch":"aaaaaaaaaaaaaaaa","need":[4],"nat":"SYM_RAND","nat_until":130}`, now)
	if s.Current(a, 4, tasks[0].Ticket, now) || len(s.Schedule(now, online)) != 0 {
		t.Fatal("random pair still granted")
	}
}

func TestReadyPoolNoTraffic(t *testing.T) {
	var s Scheduler
	now := time.Unix(1000, 0)
	a, b, c := Key{1, 2, 3}, Key{1, 2, 4}, Key{1, 2, 5}
	const roster = `{"epoch":"0123456789abcdef","ready":true,"pool":[3,4,5,6,7]}`
	const idle = `{"epoch":"0123456789abcdef","ready":true}`
	check := func(n int) []Task {
		t.Helper()
		tasks := s.Schedule(now, func(Key, time.Time) bool { return true })
		if len(tasks) != n {
			t.Fatalf("got %d links, want %d", len(tasks), n)
		}
		return tasks
	}
	s.Report(a, roster, now)
	s.Report(Key{2, 2, 6}, idle, now)
	s.Report(Key{1, 3, 7}, idle, now)
	check(0)
	now = now.Add(45 * time.Second)
	s.Report(b, idle, now)
	task := check(1)[0]
	if !s.Current(b, 3, task.Ticket, now) {
		t.Fatal("one sided roster failed")
	}
	s.Report(b, roster, now)
	s.Report(c, idle, now)
	check(3)
	s.Report(c, "", now)
	check(1)
	s.Report(a, idle, now)
	s.Report(b, idle, now)
	if s.Current(b, 3, task.Ticket, now) {
		t.Fatal("revoked ACL")
	}
	check(0)
	s.Report(a, roster, now)
	check(1)
	now = now.Add(TTL)
	check(0)
}

func TestSyncCannotRefreshPresenceOrNAT(t *testing.T) {
	s := Scheduler{RequireNAT: true}
	a, b := Key{1, 7, 2}, Key{1, 7, 3}
	now := time.Unix(100, 0)
	const initial = `{"epoch":"aaaaaaaaaaaaaaaa","nat":"CONE","nat_until":130}`
	const want = `{"epoch":"aaaaaaaaaaaaaaaa","nat":"PUBLIC","nat_until":170,"need":[3]}`
	if s.Sync(a, want, now) {
		t.Fatal("sync without heartbeat")
	}
	s.Report(a, initial, now)
	s.Report(b, initial, now)
	if !s.Sync(a, want, now.Add(time.Second)) || s.Sync(a, `{"epoch":"bbbbbbbbbbbbbbbb"}`, now) || s.Sync(Key{2, 7, 2}, want, now) {
		t.Fatal("scope or epoch")
	}
	tasks := s.Schedule(now.Add(2*time.Second), func(Key, time.Time) bool { return true })
	if len(tasks) != 1 || tasks[0].Until != 130 || tasks[0].Ticket&3 != sendB {
		t.Fatal("unexpected NAT or lease", tasks)
	}
	if !s.Sync(a, initial, now.Add(3*time.Second)) || s.Current(a, 3, tasks[0].Ticket, now.Add(4*time.Second)) {
		t.Fatal("revoked demand")
	}
	if s.Sync(a, want, now.Add(TTL)) {
		t.Fatal("expired presence renewed")
	}
}
