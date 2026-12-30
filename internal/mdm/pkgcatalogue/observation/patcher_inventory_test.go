package observation

import (
	"bytes"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/micromdm/plist"
)

func TestPatcherInventorySharesOneDecodeUntilEviction(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": []any{map[string]any{"Identifier": "com.example.other"}}})
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	cache := newPatcherInventoryCache(2, func(raw []byte) InstalledList {
		reads.Add(1)
		return ReadInstalledList(raw)
	})
	check := func(body []byte, want string) {
		t.Helper()
		if got := cache.state(body, 64); got != want {
			t.Errorf("patcher state = %q, want %q", got, want)
		}
	}
	var callers sync.WaitGroup
	for range 16 {
		callers.Go(func() { check(bytes.Clone(raw), "absent") })
	}
	callers.Wait()
	if got := reads.Load(); got != 1 {
		t.Fatalf("unchanged list decoded %d times, want once", got)
	}
	check([]byte("unreadable"), "unknown")
	check(raw, "absent")
	if got := reads.Load(); got != 2 {
		t.Fatalf("two resident lists decoded %d times, want twice", got)
	}
	check(nil, "unknown")
	check(raw, "absent")
	if got := reads.Load(); got != 4 {
		t.Fatalf("third list and reloaded oldest list brought decodes to %d, want four", got)
	}
}
