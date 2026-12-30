package observation

import (
	"crypto/sha256"
	"sync"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// Cache only the pinned patcher's presence in the stored bytes. Eligibility,
// claim and freshness still come from the current transaction on every poll.
// Keep a fixed number of small results per process, evicting the oldest first.
var patcherInventories = newPatcherInventoryCache(4096, ReadInstalledList)

type patcherInventoryKey struct {
	digest          [sha256.Size]byte
	maxVersionBytes int
}

type patcherInventoryCache struct {
	read    func([]byte) InstalledList
	mu      sync.Mutex
	entries map[patcherInventoryKey]*patcherPresence
	order   []patcherInventoryKey
	next    int
}

type patcherPresence struct {
	once  sync.Once
	state string
}

func newPatcherInventoryCache(capacity int, read func([]byte) InstalledList) *patcherInventoryCache {
	return &patcherInventoryCache{
		read:    read,
		entries: make(map[patcherInventoryKey]*patcherPresence),
		order:   make([]patcherInventoryKey, capacity),
	}
}

func (c *patcherInventoryCache) state(raw []byte, maxVersionBytes int) string {
	key := patcherInventoryKey{digest: sha256.Sum256(raw), maxVersionBytes: maxVersionBytes}
	c.mu.Lock()
	entry := c.entries[key]
	if entry == nil {
		if len(c.entries) == len(c.order) {
			delete(c.entries, c.order[c.next])
		}
		entry = &patcherPresence{}
		c.entries[key] = entry
		c.order[c.next] = key
		c.next = (c.next + 1) % len(c.order)
	}
	c.mu.Unlock()

	// Concurrent readers share the decode without blocking other lists or
	// retaining the plist, its decoded rows or any reported version.
	entry.once.Do(func() {
		entry.state, _, _ = c.read(raw).Observe(aaprelease.Pinned().BundleIdentifier, flatpkg.BundleVersionField, maxVersionBytes)
	})
	return entry.state
}
