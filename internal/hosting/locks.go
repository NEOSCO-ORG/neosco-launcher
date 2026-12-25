package hosting

import (
	"context"
	"sync"
)

const maxBulkConcurrency = 8

// lifecycleLocks coordinates host-wide, environment-wide, and per-application
// lifecycle operations without holding a single global mutex across I/O.
//
// Lock compatibility:
//   - Host lock conflicts with any host, environment, or application lock.
//   - Environment lock conflicts with host lock, the same environment lock, or
//     any application lock in the same environment.
//   - Application lock conflicts with host lock, its environment lock, or the
//     same (environment, application) lock.
//
// The internal mutex is only held for short in-memory map updates, so lock
// acquisition itself never blocks on I/O and cannot deadlock.
type lifecycleLocks struct {
	mu          sync.Mutex
	host        bool
	envs        map[string]bool
	apps        map[string]map[string]bool
	envAppCount map[string]int
	totalEnvs   int
	totalApps   int
	deploying   map[string]map[string]bool
	changed     chan struct{}
}

func (l *lifecycleLocks) signalLocked() {
	if l.changed != nil {
		close(l.changed)
		l.changed = nil
	}
}

func (l *lifecycleLocks) waitChLocked() <-chan struct{} {
	if l.changed == nil {
		l.changed = make(chan struct{})
	}
	return l.changed
}

func (l *lifecycleLocks) tryLockHost() (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.host || l.totalEnvs > 0 || l.totalApps > 0 {
		return nil, false
	}
	l.host = true
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.host = false
			l.signalLocked()
			l.mu.Unlock()
		})
	}, true
}

func (l *lifecycleLocks) tryLockEnv(env string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.host || l.envs[env] || l.envAppCount[env] > 0 {
		return nil, false
	}
	if l.envs == nil {
		l.envs = map[string]bool{}
	}
	l.envs[env] = true
	l.totalEnvs++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.envs, env)
			l.totalEnvs--
			l.signalLocked()
			l.mu.Unlock()
		})
	}, true
}

func (l *lifecycleLocks) tryLockApp(env, key string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.host || l.envs[env] || l.apps[env][key] {
		return nil, false
	}
	if l.apps == nil {
		l.apps = map[string]map[string]bool{}
	}
	if l.apps[env] == nil {
		l.apps[env] = map[string]bool{}
	}
	if l.envAppCount == nil {
		l.envAppCount = map[string]int{}
	}
	l.apps[env][key] = true
	l.envAppCount[env]++
	l.totalApps++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.apps[env], key)
			if len(l.apps[env]) == 0 {
				delete(l.apps, env)
			}
			l.envAppCount[env]--
			if l.envAppCount[env] == 0 {
				delete(l.envAppCount, env)
			}
			l.totalApps--
			l.signalLocked()
			l.mu.Unlock()
		})
	}, true
}

func (l *lifecycleLocks) tryLockApps(env string, keys []string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.host || l.envs[env] {
		return nil, false
	}
	unique := make([]string, 0, len(keys))
	seen := make(map[string]bool, len(keys))
	for _, key := range keys {
		if seen[key] {
			continue
		}
		if l.apps[env][key] {
			return nil, false
		}
		seen[key] = true
		unique = append(unique, key)
	}
	if len(unique) == 0 {
		return func() {}, true
	}
	if l.apps == nil {
		l.apps = map[string]map[string]bool{}
	}
	if l.apps[env] == nil {
		l.apps[env] = map[string]bool{}
	}
	if l.envAppCount == nil {
		l.envAppCount = map[string]int{}
	}
	for _, key := range unique {
		l.apps[env][key] = true
	}
	l.envAppCount[env] += len(unique)
	l.totalApps += len(unique)
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			for _, key := range unique {
				delete(l.apps[env], key)
			}
			if len(l.apps[env]) == 0 {
				delete(l.apps, env)
			}
			l.envAppCount[env] -= len(unique)
			if l.envAppCount[env] == 0 {
				delete(l.envAppCount, env)
			}
			l.totalApps -= len(unique)
			l.signalLocked()
			l.mu.Unlock()
		})
	}, true
}

func (l *lifecycleLocks) lockApp(ctx context.Context, env, key string) (func(), error) {
	for {
		if unlock, ok := l.tryLockApp(env, key); ok {
			return unlock, nil
		}
		l.mu.Lock()
		if !l.host && !l.envs[env] && !l.apps[env][key] {
			l.mu.Unlock()
			continue
		}
		ch := l.waitChLocked()
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ch:
		}
	}
}

func (l *lifecycleLocks) isBusy(env, key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.host || l.envs[env] || l.apps[env][key]
}

// tryStartDeploy reserves the unlocked staging phase for a single application
// so two concurrent Deploy calls on the same application still return ErrBusy
// without holding any lifecycle lock during downloads or extraction.
func (l *lifecycleLocks) tryStartDeploy(env, key string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.deploying[env][key] {
		return nil, false
	}
	if l.deploying == nil {
		l.deploying = map[string]map[string]bool{}
	}
	if l.deploying[env] == nil {
		l.deploying[env] = map[string]bool{}
	}
	l.deploying[env][key] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.deploying[env], key)
			if len(l.deploying[env]) == 0 {
				delete(l.deploying, env)
			}
			l.mu.Unlock()
		})
	}, true
}

// runBounded executes fn(0..n-1) across a bounded worker pool, stopping new
// dispatches when ctx is canceled and waiting for all started workers to finish.
func runBounded(ctx context.Context, n int, fn func(i int)) {
	if n <= 0 {
		return
	}
	workers := min(n, maxBulkConcurrency)
	if workers == 1 {
		if ctx.Err() == nil {
			fn(0)
		}
		return
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					continue
				}
				fn(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		select {
		case jobs <- i:
		case <-ctx.Done():
			i = n
		}
	}
	close(jobs)
	wg.Wait()
}
