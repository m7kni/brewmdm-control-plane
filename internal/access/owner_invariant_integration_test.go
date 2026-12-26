package access

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The barrier delegates to the real appender and holds the transaction just
// before commit. The second operation must actually wait on the invariant lock.
type commitBarrier struct {
	reached chan struct{}
	release chan struct{}
}

func (b commitBarrier) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	close(b.reached)
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Two Owners who disable each other at the same moment leave one Owner. The
// second change waits on the invariant lock before it reads any authority, so
// it sees that the first disabled its actor. Reading first would admit both.
func TestOwnerInvariantSerializesTwoOwnersDisablingEachOther(t *testing.T) {
	h := startAccessLifecycleCompleteSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	one := seedLifecycleSession(ctx, t, h, authz.Owner)
	other := seedLifecycleSession(ctx, t, h, authz.Owner)
	barrier := commitBarrier{make(chan struct{}), make(chan struct{})}
	first, second := make(chan error, 1), make(chan error, 1)
	disable := func(appender audit.Appender, actor, subject auth.Session) error {
		return NewService(h.ApplicationPool(), appender).ChangeLifecycle(ctx, actor, subject.UserID, Disable)
	}
	go func() { first <- disable(barrier, one, other) }()
	select {
	case <-barrier.reached:
	case err := <-first:
		t.Fatalf("first operation failed before barrier: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() { second <- disable(audit.NewPostgresAppender(), other, one) }()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	waiting := false
	for !waiting {
		var count int
		if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		waiting = count > 0
		if !waiting {
			select {
			case err := <-second:
				close(barrier.release)
				t.Fatalf("second did not wait for invariant lock: %v", err)
			case <-ticker.C:
			case <-ctx.Done():
				close(barrier.release)
				t.Fatal(ctx.Err())
			}
		}
	}
	close(barrier.release)
	if err := <-first; err != nil {
		t.Fatalf("first commit: %v", err)
	}
	if err := <-second; !errors.Is(err, ErrForbidden) {
		t.Fatalf("second change by a disabled Owner: %v, want forbidden", err)
	}
	var remaining int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE u.state='active' AND a.role='owner'`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("remaining Owners=%d err=%v", remaining, err)
	}
}
