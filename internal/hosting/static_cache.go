package hosting

import (
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type rootCacheKey struct {
	release bool
	path    string
}

func rootKey(c state.Config) rootCacheKey {
	return rootCacheKey{
		release: c.Release != nil,
		path:    c.Path,
	}
}

const (
	cachedRootEvictedBit int64 = 1 << 62
	cachedRootRefMask    int64 = cachedRootEvictedBit - 1
)

type cachedRoot struct {
	key    rootCacheKey
	root   *os.Root
	state  atomic.Int64
	closed bool
	done   chan struct{}
}

func (e *cachedRoot) tryAcquire() bool {
	for {
		cur := e.state.Load()
		if cur&cachedRootEvictedBit != 0 {
			return false
		}
		if e.state.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

type rootLease struct {
	cache    *staticRootCache
	entry    *cachedRoot
	root     *os.Root
	released bool
}

func (l *rootLease) Root() *os.Root {
	if l == nil {
		return nil
	}
	if l.entry != nil {
		return l.entry.root
	}
	return l.root
}

func (l *rootLease) Release() {
	if l == nil || l.released {
		return
	}
	l.released = true
	if l.cache == nil {
		if l.root != nil {
			_ = l.root.Close()
		}
		return
	}
	l.cache.release(l.entry)
}

type staticRootCache struct {
	snapshot atomic.Pointer[map[rootCacheKey]*cachedRoot]
	mu       sync.Mutex
	cond     *sync.Cond
	entries  map[rootCacheKey]*cachedRoot
	draining map[rootCacheKey][]*cachedRoot
	opening  map[rootCacheKey]int
	removing map[rootCacheKey]int
	closed   bool
}

func (c *staticRootCache) publishSnapshotLocked() {
	if len(c.entries) == 0 {
		c.snapshot.Store(nil)
		return
	}
	snap := make(map[rootCacheKey]*cachedRoot, len(c.entries))
	for k, v := range c.entries {
		snap[k] = v
	}
	c.snapshot.Store(&snap)
}

func (c *staticRootCache) evictEntryLocked(entry *cachedRoot) *os.Root {
	old := entry.state.Or(cachedRootEvictedBit)
	if old&cachedRootRefMask == 0 {
		if !entry.closed {
			entry.closed = true
			return entry.root
		}
		return nil
	}
	if entry.done == nil {
		entry.done = make(chan struct{})
	}
	if c.draining == nil {
		c.draining = make(map[rootCacheKey][]*cachedRoot)
	}
	c.draining[entry.key] = append(c.draining[entry.key], entry)
	return nil
}

func (c *staticRootCache) ensureCondLocked() {
	if c.cond == nil {
		c.cond = sync.NewCond(&c.mu)
	}
}

func (c *staticRootCache) signalLocked() {
	if c.cond != nil {
		c.cond.Broadcast()
	}
}

func (c *staticRootCache) decOpeningLocked(k rootCacheKey) {
	if n := c.opening[k]; n > 1 {
		c.opening[k] = n - 1
	} else {
		delete(c.opening, k)
		c.signalLocked()
	}
}

func (c *staticRootCache) removeDrainingLocked(entry *cachedRoot) {
	list := c.draining[entry.key]
	if len(list) == 0 {
		return
	}
	for i, item := range list {
		if item == entry {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(c.draining, entry.key)
	} else {
		c.draining[entry.key] = list
	}
}

func (c *staticRootCache) acquire(h *Host, cfg state.Config) (*rootLease, error) {
	k := rootKey(cfg)

	if snap := c.snapshot.Load(); snap != nil {
		if entry, ok := (*snap)[k]; ok && entry.tryAcquire() {
			return &rootLease{cache: c, entry: entry}, nil
		}
	}

	c.mu.Lock()
	if c.removing[k] > 0 {
		c.mu.Unlock()
		return nil, fs.ErrNotExist
	}
	if !c.closed {
		if entry, ok := c.entries[k]; ok {
			entry.state.Add(1)
			c.mu.Unlock()
			return &rootLease{cache: c, entry: entry}, nil
		}
	}
	if c.opening == nil {
		c.opening = make(map[rootCacheKey]int)
	}
	c.opening[k]++
	c.mu.Unlock()

	root, err := h.siteRoot(cfg)
	if err != nil {
		c.mu.Lock()
		c.decOpeningLocked(k)
		c.mu.Unlock()
		return nil, err
	}

	c.mu.Lock()
	if c.removing[k] > 0 {
		c.mu.Unlock()
		_ = root.Close()
		c.mu.Lock()
		c.decOpeningLocked(k)
		c.mu.Unlock()
		return nil, fs.ErrNotExist
	}
	if c.closed {
		c.decOpeningLocked(k)
		c.mu.Unlock()
		return &rootLease{root: root}, nil
	}
	if existing, ok := c.entries[k]; ok {
		existing.state.Add(1)
		c.mu.Unlock()
		_ = root.Close()
		c.mu.Lock()
		c.decOpeningLocked(k)
		c.mu.Unlock()
		return &rootLease{cache: c, entry: existing}, nil
	}
	if c.entries == nil {
		c.entries = make(map[rootCacheKey]*cachedRoot)
	}
	entry := &cachedRoot{key: k, root: root}
	entry.state.Store(1)
	c.entries[k] = entry
	c.publishSnapshotLocked()
	c.decOpeningLocked(k)
	c.mu.Unlock()
	return &rootLease{cache: c, entry: entry}, nil
}

func (c *staticRootCache) acquireForScan(h *Host, cfg state.Config) (*rootLease, error) {
	k := rootKey(cfg)

	c.mu.Lock()
	if c.removing[k] > 0 {
		c.mu.Unlock()
		return nil, fs.ErrNotExist
	}
	if !c.closed {
		if entry, ok := c.entries[k]; ok {
			entry.state.Add(1)
			c.mu.Unlock()
			return &rootLease{cache: c, entry: entry}, nil
		}
	}
	if c.opening == nil {
		c.opening = make(map[rootCacheKey]int)
	}
	c.opening[k]++
	c.mu.Unlock()

	root, err := h.siteRoot(cfg)
	if err != nil {
		c.mu.Lock()
		c.decOpeningLocked(k)
		c.mu.Unlock()
		return nil, err
	}

	c.mu.Lock()
	if c.removing[k] > 0 {
		c.mu.Unlock()
		_ = root.Close()
		c.mu.Lock()
		c.decOpeningLocked(k)
		c.mu.Unlock()
		return nil, fs.ErrNotExist
	}
	entry := &cachedRoot{
		key:  k,
		root: root,
		done: make(chan struct{}),
	}
	entry.state.Store(cachedRootEvictedBit | 1)
	if c.draining == nil {
		c.draining = make(map[rootCacheKey][]*cachedRoot)
	}
	c.draining[k] = append(c.draining[k], entry)
	c.decOpeningLocked(k)
	c.mu.Unlock()
	return &rootLease{cache: c, entry: entry}, nil
}

func (c *staticRootCache) release(entry *cachedRoot) {
	if entry.state.Add(-1) != cachedRootEvictedBit {
		return
	}

	c.mu.Lock()
	if entry.closed {
		c.mu.Unlock()
		return
	}
	entry.closed = true
	toClose := entry.root
	c.mu.Unlock()

	_ = toClose.Close()

	c.mu.Lock()
	done := entry.done
	c.removeDrainingLocked(entry)
	c.signalLocked()
	c.mu.Unlock()

	if done != nil {
		close(done)
	}
}

func (c *staticRootCache) evict(k rootCacheKey, wait bool) {
	var toClose *os.Root
	var waits []chan struct{}

	c.mu.Lock()
	if entry, ok := c.entries[k]; ok {
		delete(c.entries, k)
		c.publishSnapshotLocked()
		toClose = c.evictEntryLocked(entry)
	}
	if wait {
		for _, entry := range c.draining[k] {
			if entry.done == nil {
				entry.done = make(chan struct{})
			}
			waits = append(waits, entry.done)
		}
	}
	c.mu.Unlock()

	if toClose != nil {
		_ = toClose.Close()
	}
	for _, ch := range waits {
		<-ch
	}
}

func (c *staticRootCache) beginRemove(k rootCacheKey) func() {
	var toClose *os.Root

	c.mu.Lock()
	if c.removing == nil {
		c.removing = make(map[rootCacheKey]int)
	}
	c.removing[k]++
	if entry, ok := c.entries[k]; ok {
		delete(c.entries, k)
		c.publishSnapshotLocked()
		toClose = c.evictEntryLocked(entry)
	}
	c.mu.Unlock()

	if toClose != nil {
		_ = toClose.Close()
	}

	c.mu.Lock()
	c.ensureCondLocked()
	for c.opening[k] > 0 || len(c.draining[k]) > 0 {
		c.cond.Wait()
	}
	c.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			if n := c.removing[k]; n > 1 {
				c.removing[k] = n - 1
			} else {
				delete(c.removing, k)
			}
			c.mu.Unlock()
		})
	}
}

func (c *staticRootCache) closeAll() {
	var toClose []*os.Root

	c.mu.Lock()
	c.closed = true
	for k, entry := range c.entries {
		delete(c.entries, k)
		if r := c.evictEntryLocked(entry); r != nil {
			toClose = append(toClose, r)
		}
	}
	c.publishSnapshotLocked()
	c.mu.Unlock()

	for _, r := range toClose {
		_ = r.Close()
	}
}

type retainedAssetIndex struct {
	activePath string
	assets     map[string]string
}

type versionedAssetCache struct {
	mu       sync.Mutex
	entries  map[string]*retainedAssetIndex
	gen      map[string]uint64
	inflight map[string]chan struct{}
	builds   atomic.Int64
}

func (c *versionedAssetCache) invalidate(prefix string) {
	c.mu.Lock()
	if c.gen == nil {
		c.gen = make(map[string]uint64)
	}
	c.gen[prefix]++
	delete(c.entries, prefix)
	c.mu.Unlock()
}

func (c *versionedAssetCache) invalidateEnv(env string) {
	envPrefix := "/" + env + "/"
	c.mu.Lock()
	if c.gen == nil {
		c.gen = make(map[string]uint64)
	}
	for prefix := range c.entries {
		if strings.HasPrefix(prefix, envPrefix) {
			c.gen[prefix]++
			delete(c.entries, prefix)
		}
	}
	for prefix := range c.inflight {
		if strings.HasPrefix(prefix, envPrefix) {
			c.gen[prefix]++
		}
	}
	c.mu.Unlock()
}

func (c *versionedAssetCache) clear() {
	c.mu.Lock()
	if c.gen == nil {
		c.gen = make(map[string]uint64)
	}
	for prefix := range c.entries {
		c.gen[prefix]++
		delete(c.entries, prefix)
	}
	for prefix := range c.inflight {
		c.gen[prefix]++
	}
	c.mu.Unlock()
}

func (c *versionedAssetCache) lookup(h *Host, a state.Application, name string) (string, bool) {
	prefix := a.Prefix()
	activePath := a.Active.Path
	for {
		c.mu.Lock()
		if idx, ok := c.entries[prefix]; ok && idx.activePath == activePath {
			rel, found := idx.assets[name]
			c.mu.Unlock()
			return rel, found
		}
		if wait, ok := c.inflight[prefix]; ok {
			c.mu.Unlock()
			<-wait
			continue
		}
		if c.gen == nil {
			c.gen = make(map[string]uint64)
		}
		if c.inflight == nil {
			c.inflight = make(map[string]chan struct{})
		}
		startGen := c.gen[prefix]
		done := make(chan struct{})
		c.inflight[prefix] = done
		c.mu.Unlock()

		idx, ok := h.buildRetainedAssetIndex(a)

		stillCurrent := ok && h.isCurrentActivePath(prefix, activePath)
		c.mu.Lock()
		if stillCurrent && c.gen[prefix] == startGen {
			if c.entries == nil {
				c.entries = make(map[string]*retainedAssetIndex)
			}
			c.entries[prefix] = idx
		}
		delete(c.inflight, prefix)
		close(done)
		c.mu.Unlock()

		if !ok {
			return "", false
		}
		rel, found := idx.assets[name]
		return rel, found
	}
}

func (h *Host) isCurrentActivePath(prefix, activePath string) bool {
	h.routesMu.RLock()
	cur, ok := h.routes[prefix]
	h.routesMu.RUnlock()
	return ok && cur.Active != nil && cur.Active.Release != nil && cur.Active.Path == activePath
}

func (h *Host) acquireSiteRoot(c state.Config) (*rootLease, error) {
	return h.rootCache.acquire(h, c)
}

func (h *Host) lookupRetainedAsset(a state.Application, name string) (string, bool) {
	return h.versionedAssets.lookup(h, a, name)
}

func (h *Host) buildRetainedAssetIndex(a state.Application) (*retainedAssetIndex, bool) {
	h.versionedAssets.builds.Add(1)
	history, err := h.db.History(a.Environment, a.Key)
	if err != nil {
		return nil, false
	}
	assets := make(map[string]string)
	seen := map[string]bool{a.Active.Path: true}
	for _, d := range history {
		if d.Release == nil || seen[d.Config.Path] {
			continue
		}
		seen[d.Config.Path] = true
		lease, err := h.rootCache.acquireForScan(h, d.Config)
		if err != nil {
			continue
		}
		indexReleaseVersionedAssets(lease.Root(), d.Config.Path, assets)
		lease.Release()
	}
	return &retainedAssetIndex{
		activePath: a.Active.Path,
		assets:     assets,
	}, true
}

func indexReleaseVersionedAssets(root *os.Root, releasePath string, assets map[string]string) {
	_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == "." {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !fs.ValidPath(p) || strings.ContainsAny(p, "\\:") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		st, err := root.Lstat(p)
		if err != nil {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if st.Mode()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if st.IsDir() {
			return nil
		}
		if !st.Mode().IsRegular() {
			return nil
		}
		if versionedAsset.MatchString(p) {
			if _, exists := assets[p]; !exists {
				assets[p] = releasePath
			}
		}
		return nil
	})
}
