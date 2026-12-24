package devauth

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type budgetAuditor struct {
	mu     sync.Mutex
	events []UseEvent
}

func (auditor *budgetAuditor) DevAuthUsed(_ context.Context, event UseEvent) error {
	auditor.mu.Lock()
	defer auditor.mu.Unlock()
	auditor.events = append(auditor.events, event)
	return nil
}

func TestAuthenticateBoundsRefusalAuditEvents(t *testing.T) {
	var auditor budgetAuditor
	authenticator, credential, err := New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), &auditor)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	authenticator.now = func() time.Time { return now }
	for i := 0; i < 35; i++ {
		origin := "https://localhost"
		if i%2 != 0 {
			origin = "https://public.example.test"
		}
		if err := authenticator.Authenticate(context.Background(), origin, []byte("wrong")); !errors.Is(err, ErrRefused) {
			t.Fatalf("refusal %d: %v", i, err)
		}
	}
	if len(auditor.events) != 30 {
		t.Fatalf("refusal audit events = %d, want 30", len(auditor.events))
	}
	for _, event := range auditor.events {
		if event.Outcome != OutcomeRefused {
			t.Fatalf("unexpected audit outcome: %v", event.Outcome)
		}
	}
	if err := authenticator.Authenticate(context.Background(), "https://localhost", credential.Presentation()); err != nil {
		t.Fatalf("accepted authentication: %v", err)
	}
	if len(auditor.events) != 31 || auditor.events[30].Outcome != OutcomeAccepted {
		t.Fatalf("accepted audit event missing: %#v", auditor.events)
	}
	now = now.Add(time.Minute)
	if err := authenticator.Authenticate(context.Background(), "https://localhost", []byte("wrong")); !errors.Is(err, ErrRefused) {
		t.Fatalf("new-window refusal: %v", err)
	}
	if len(auditor.events) != 32 || auditor.events[31].Outcome != OutcomeRefused {
		t.Fatalf("new-window refusal audit missing: %#v", auditor.events)
	}

	// Concurrent requests share the same budget, not one budget per goroutine.
	now = now.Add(time.Minute)
	var wg sync.WaitGroup
	results := make(chan error, 50)
	for i := 0; i < cap(results); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- authenticator.Authenticate(context.Background(), "https://localhost", []byte("wrong"))
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if !errors.Is(err, ErrRefused) {
			t.Errorf("concurrent refusal: %v", err)
		}
	}
	if len(auditor.events) != 62 {
		t.Fatalf("concurrent audit events = %d, want 62 total", len(auditor.events))
	}
	for _, event := range auditor.events[32:] {
		if event.Outcome != OutcomeRefused {
			t.Fatalf("concurrent audit outcome: %v", event.Outcome)
		}
	}
}
