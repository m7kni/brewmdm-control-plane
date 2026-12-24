package command

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
	"pgregory.net/rapid"
)

func TestSynctestDefaultCommandTTLExpiryWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		enrol := uuid.New()
		// NewMachine(nil) defaults to time.Now, which inside synctest uses the bubble's virtual clock.
		machine := NewMachine(nil)
		start := time.Now()
		expiresAt := start.Add(DefaultCommandTTL)

		cmd := QueueCommand{
			EnrolmentID: enrol,
			UUID:        "ttl-cmd",
			RequestType: "DeviceInformation",
			Raw:         []byte("payload"),
			ExpiresAt:   expiresAt,
		}
		if err := machine.Enqueue(cmd); err != nil {
			t.Fatal(err)
		}

		// One nanosecond before the 7-day retention deadline, the command is still deliverable.
		time.Sleep(DefaultCommandTTL - time.Nanosecond)
		if alarms := machine.ParkExpired(); len(alarms) != 0 {
			t.Fatalf("parked before TTL elapsed: %#v", alarms)
		}
		reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmd.UUID {
			t.Fatalf("poll just before TTL = %#v, %v; want %s", reply, err, cmd.UUID)
		}
		// Defer back to queued, then cross the exact expiry instant.
		if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: cmd.UUID, Status: "NotNow"}); err != nil {
			t.Fatal(err)
		}

		time.Sleep(time.Nanosecond)
		if got := time.Since(start); got != 7*24*time.Hour {
			t.Fatalf("virtual elapsed = %v, want 7d", got)
		}
		alarms := machine.ParkExpired()
		if len(alarms) != 1 || alarms[0].CommandUUID != cmd.UUID || alarms[0].Reason != "expired" {
			t.Fatalf("ParkExpired at deadline = %#v", alarms)
		}
		snap, ok := machine.Command(cmd.UUID)
		if !ok || snap.State != StateParked {
			t.Fatalf("state at deadline = %#v, %t; want parked (never failed)", snap, ok)
		}
		if next, err := machine.ReportAndNext(enrol, Result{Status: "Idle"}); err != nil || next.Command != nil {
			t.Fatalf("expired command offered after TTL: %#v, %v", next, err)
		}
	})
}

func TestSynctestRetentionSweeperAndConcurrentPolls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		enrol := uuid.New()
		machine := NewMachine(nil)
		start := time.Now()

		for _, item := range []struct {
			id  string
			ttl time.Duration
		}{
			{"short-2h", 2 * time.Hour},
			{"medium-48h", 48 * time.Hour},
			{"week-7d", DefaultCommandTTL},
		} {
			if err := machine.Enqueue(QueueCommand{
				EnrolmentID: enrol,
				UUID:        item.id,
				RequestType: "DeviceInformation",
				Raw:         []byte(item.id),
				ExpiresAt:   start.Add(item.ttl),
			}); err != nil {
				t.Fatal(err)
			}
		}

		var mu sync.Mutex
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var sweeperAlarms []Alarm
		done := make(chan struct{})
		go func() {
			defer close(done)
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					mu.Lock()
					sweeperAlarms = append(sweeperAlarms, machine.ParkExpired()...)
					mu.Unlock()
				}
			}
		}()

		// Poll at t=1h -> short-2h goes in-flight, device replies NotNow so it waits in queue.
		time.Sleep(time.Hour)
		synctest.Wait()
		mu.Lock()
		reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != "short-2h" {
			mu.Unlock()
			t.Fatalf("t=1h poll = %#v, %v", reply, err)
		}
		if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: "short-2h", Status: "NotNow"}); err != nil {
			mu.Unlock()
			t.Fatal(err)
		}
		mu.Unlock()

		// At t=2h, the hourly sweeper parks short-2h without touching medium-48h or week-7d.
		time.Sleep(time.Hour)
		synctest.Wait()
		mu.Lock()
		if len(sweeperAlarms) != 1 || sweeperAlarms[0].CommandUUID != "short-2h" {
			mu.Unlock()
			t.Fatalf("at t=2h alarms = %#v, want [short-2h]", sweeperAlarms)
		}
		// Polling at t=2h now delivers medium-48h (leaves it in-flight until it expires at 48h).
		reply, err = machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != "medium-48h" {
			mu.Unlock()
			t.Fatalf("t=2h poll = %#v, %v", reply, err)
		}
		mu.Unlock()

		// Advance across the remaining 7-day retention window instantaneously in virtual time.
		time.Sleep(DefaultCommandTTL - 2*time.Hour)
		synctest.Wait()

		cancel()
		<-done

		mu.Lock()
		defer mu.Unlock()
		if len(sweeperAlarms) != 3 {
			t.Fatalf("total sweeper alarms = %#v, want 3 parked commands", sweeperAlarms)
		}
		for _, id := range []string{"short-2h", "medium-48h", "week-7d"} {
			snap, ok := machine.Command(id)
			if !ok || snap.State != StateParked {
				t.Fatalf("command %s state = %#v, %t; want parked", id, snap, ok)
			}
		}
	})
}

type synctestSlowService struct {
	id         uuid.UUID
	delay      time.Duration
	obsolete   bool
	retryErr   error
	retryReply Reply
	calls      int
}

func (s *synctestSlowService) ResolveEnrolment(ctx context.Context, _ *x509.Certificate, _ *mdm.Enrollment) (uuid.UUID, error) {
	timer := time.NewTimer(s.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return uuid.Nil, ctx.Err()
	case <-timer.C:
		return s.id, nil
	}
}

func (s *synctestSlowService) ReportAndNextWithCertificate(ctx context.Context, _ uuid.UUID, _ *x509.Certificate, _ *mdm.Enrollment, result Result) (Reply, error) {
	s.calls++
	if s.obsolete && result.CommandUUID != "" {
		return Reply{}, ErrUnknownCommand
	}
	if s.retryErr != nil {
		return Reply{}, s.retryErr
	}
	if ctx.Err() != nil {
		return Reply{}, ctx.Err()
	}
	return s.retryReply, nil
}

func TestSynctestHandlerDeadlineAndRetry(t *testing.T) {
	t.Run("deadline exceeded returns 503 at exact virtual timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			service := &synctestSlowService{id: uuid.New(), delay: 10 * time.Second}
			body, err := plist.Marshal(map[string]any{"UDID": "dev-1", "Status": "Idle"})
			if err != nil {
				t.Fatal(err)
			}
			const timeout = 3 * time.Second
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()

			req := httptest.NewRequest(http.MethodPut, mdmboundary.ConnectPath, bytes.NewReader(body)).WithContext(ctx)
			rec := httptest.NewRecorder()
			NewHandler(HandlerConfig{Verifier: commandAcceptingVerifier{}, Service: service}).ServeHTTP(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", rec.Code)
			}
			if got := time.Since(start); got != timeout {
				t.Fatalf("virtual elapsed = %v, want %v", got, timeout)
			}
			if service.calls != 0 {
				t.Fatalf("ReportAndNext called %d times after resolution timeout", service.calls)
			}
		})
	})

	t.Run("obsolete result retry failure maps ErrUnauthenticated to 400 and infra error to 503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			body, err := plist.Marshal(map[string]any{"UDID": "dev-1", "CommandUUID": "old-cmd", "Status": "Acknowledged"})
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				retryErr error
				wantCode int
			}{
				{ErrUnauthenticated, http.StatusBadRequest},
				{errors.New("transient store failure"), http.StatusServiceUnavailable},
			} {
				service := &synctestSlowService{id: uuid.New(), obsolete: true, retryErr: tc.retryErr}
				req := httptest.NewRequest(http.MethodPut, mdmboundary.ConnectPath, bytes.NewReader(body))
				rec := httptest.NewRecorder()
				NewHandler(HandlerConfig{Verifier: commandAcceptingVerifier{}, Service: service}).ServeHTTP(rec, req)
				if rec.Code != tc.wantCode || service.calls != 2 {
					t.Fatalf("err=%v: status=%d calls=%d, want status=%d calls=2", tc.retryErr, rec.Code, service.calls, tc.wantCode)
				}
			}
		})
	})
}

func TestSynctestRetentionBoundsAndHoldCutoff(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(inner *rapid.T) {
			minutes := rapid.IntRange(0, int(14*24*60)).Draw(inner, "retentionMinutes")
			d := time.Duration(minutes) * time.Minute
			q := NewPostgresQueue(nil).WithLocationRetention(d)
			got := q.retention(t.Context(), nil)
			want := d
			if d < MinimumLocationRetention || d > MaximumLocationRetention {
				want = DefaultLocationRetention
			}
			if got != want {
				inner.Fatalf("retention(%v) = %v, want %v", d, got, want)
			}

			sleep := time.Duration(rapid.IntRange(1, 240).Draw(inner, "sleepMinutes")) * time.Minute
			time.Sleep(sleep)
			now := time.Now()
			if diff := now.Sub(ordinaryHoldCutoff(now)); diff != mdmboundary.DeviceConfiguredHoldBound {
				inner.Fatalf("ordinaryHoldCutoff delta = %v, want %v", diff, mdmboundary.DeviceConfiguredHoldBound)
			}
		})
	})
}
