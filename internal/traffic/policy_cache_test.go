package traffic

import (
	"sync"
	"testing"
	"time"
)

func TestPolicyConcurrentFirstUse(t *testing.T) {
	e := &Engine{cache: policyCache{}, layers: map[string]string{"lab/api": `{"inFlight":3}`}}
	const workers = 32
	start := make(chan struct{})
	results := make(chan *policy, workers)
	for range workers {
		go func() {
			<-start
			results <- e.lookup("lab", "api")
		}()
	}
	close(start)
	want := <-results
	if want.InFlight != 3 {
		t.Fatal("missing app policy")
	}
	for i := 1; i < workers; i++ {
		if <-results != want {
			t.Fatal("concurrent requests compiled separate policies for the same app")
		}
	}
}

func BenchmarkPolicyColdBurst(b *testing.B) {
	e := &Engine{layers: map[string]string{"lab/api": `{"inFlight":3}`}}
	b.ReportAllocs()
	for b.Loop() {
		e.invalidatePolicyCache()
		var group sync.WaitGroup
		for range 32 {
			group.Go(func() { e.lookup("lab", "api") })
		}
		group.Wait()
	}
}

func TestPolicyCompilationDoesNotBlockOtherRoutesOrReload(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	old := &policy{}
	e := &Engine{
		layers: map[string]string{"lab/api": `{"inFlight":5}`},
		cache: policyCache{"lab/api": sync.OnceValue(func() *policy {
			close(started)
			<-release
			return old
		})},
	}
	done := make(chan *policy, 1)
	go func() { done <- e.lookup("lab", "api") }()
	<-started
	fresh := make(chan *policy, 1)
	go func() {
		e.lookup("lab", "other")
		e.invalidatePolicyCache()
		fresh <- e.lookup("lab", "api")
	}()
	select {
	case current := <-fresh:
		unblock()
		if <-done != old || current.InFlight != 5 || e.lookup("lab", "api") != current {
			t.Fatal("late compilation replaced the new generation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("unrelated route or reload waited for the old compiler")
	}
}
