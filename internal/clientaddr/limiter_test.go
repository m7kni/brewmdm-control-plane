package clientaddr

import (
	"testing"
	"time"
)

func TestLimiterSpendsAndRenewsAWindow(t *testing.T) {
	l := NewLimiter(2, 60, 2)
	now := time.Unix(1_700_000_000, 0)
	for range 2 {
		if _, ok := l.Take("a", now); !ok {
			t.Fatal("an attempt inside the window was refused")
		}
	}
	if wait, ok := l.Take("a", now.Add(time.Second)); ok || wait != 59*time.Second {
		t.Fatalf("third attempt: wait=%s admitted=%v", wait, ok)
	}
	if _, ok := l.Take("b", now); !ok {
		t.Fatal("another key shared the window")
	}
	if _, ok := l.Take("a", now.Add(time.Minute)); !ok {
		t.Fatal("a finished window was not renewed")
	}
	l.Take("c", now.Add(time.Minute))
	if len(l.seen) > 2 {
		t.Fatalf("limiter holds %d keys, capacity 2", len(l.seen))
	}
}
