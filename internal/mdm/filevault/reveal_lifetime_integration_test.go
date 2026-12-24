package filevault

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// useRevealLifetimes installs a lifetime source for one test and restores the
// previous one when it ends. Tests that call it never run in parallel.
func useRevealLifetimes(t *testing.T, idle, absolute time.Duration, failure error) {
	t.Helper()
	previous := auth.UseGeneralSessionLifetimes(func(context.Context, pgx.Tx) (auth.GeneralSessionLifetimes, error) {
		if failure != nil {
			return auth.GeneralSessionLifetimes{}, failure
		}
		return auth.GeneralSessionLifetimes{Idle: idle, Absolute: absolute}, nil
	})
	t.Cleanup(func() { auth.UseGeneralSessionLifetimes(previous) })
}

// agedRevealSession is a reveal session signed in createdAgo ago and last used
// lastSeenAgo ago, with the expiry the shipped 30-minute idle and 12-hour
// absolute lifetimes gave it and a step-up proof of this moment.
func agedRevealSession(f *repairFixture, createdAgo, lastSeenAgo time.Duration) revealCaller {
	f.t.Helper()
	caller := revealSession(f)
	token, _ := auth.SessionCredentialDigests(caller.token, caller.csrf)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions
SET created_at = clock_timestamp() - make_interval(secs => $2),
    last_seen_at = clock_timestamp() - make_interval(secs => $3),
    idle_expires_at = clock_timestamp() - make_interval(secs => $3) + interval '30 minutes',
    absolute_expires_at = clock_timestamp() - make_interval(secs => $2) + interval '12 hours'
WHERE token_digest = $1`, token[:], createdAgo.Seconds(), lastSeenAgo.Seconds()); err != nil {
		f.t.Fatal(err)
	}
	return caller
}

// A recovery key reveal authenticates the browser session itself, outside the
// session gate, so it must hold the session to the configured lifetimes too
// (#1567): one the settings have ended reveals nothing, while the stored expiry columns still read as live.
func TestFileVaultRevealRefusesASessionTheLifetimesEnded(t *testing.T) {
	const prk = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF"
	f := newRepairFixture(t)
	revealReady(f, prk)
	service := NewRevealService(f.h.ApplicationPool(), revealCustody(f))
	for _, tc := range []struct {
		name                    string
		createdAgo, lastSeenAgo time.Duration
		idle, absolute          time.Duration
	}{
		{"idle 20 minutes under a 5-minute timeout", time.Hour, 20 * time.Minute, 5 * time.Minute, 12 * time.Hour},
		{"10 hours old under a 1-hour lifetime", 10 * time.Hour, time.Minute, 30 * time.Minute, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.t = t
			caller := agedRevealSession(f, tc.createdAgo, tc.lastSeenAgo)
			useRevealLifetimes(t, 30*time.Minute, 12*time.Hour, nil)
			if revealed, _, err := service.RevealInWindow(f.ctx, caller.credentials(), f.device, "device_recovery"); err != nil || revealed.RecoveryKey != prk {
				t.Fatalf("window reveal on a live session: key=%t err=%v", revealed.RecoveryKey == prk, err)
			}
			audited := f.count(`SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed'`)

			useRevealLifetimes(t, tc.idle, tc.absolute, nil)
			if revealed, _, err := service.RevealInWindow(f.ctx, caller.credentials(), f.device, "device_recovery"); !errors.Is(err, ErrRevealUnauthenticated) || revealed.RecoveryKey != "" {
				t.Errorf("window reveal on an ended session: key=%t err=%v, want ErrRevealUnauthenticated", revealed.RecoveryKey != "", err)
			}
			if after := f.count(`SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed'`); after != audited {
				t.Errorf("an ended session added %d reveal audit events", after-audited)
			}
		})
	}
}

// The re-proof under lock applies the lifetimes again: a setting shortened
// after the admission read still refuses the reveal.
func TestFileVaultRevealReprovesTheLifetimesUnderLock(t *testing.T) {
	f := newRepairFixture(t)
	revealReady(f, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF")
	caller := agedRevealSession(f, time.Hour, 20*time.Minute)
	useRevealLifetimes(t, 30*time.Minute, 12*time.Hour, nil)
	service := NewRevealService(f.h.ApplicationPool(), revealCustody(f)).WithTestHooks(RevealTestHooks{
		AfterAdmission: func() { useRevealLifetimes(t, 5*time.Minute, 12*time.Hour, nil) },
	})
	if revealed, _, err := service.RevealInWindow(f.ctx, caller.credentials(), f.device, "device_recovery"); !errors.Is(err, ErrRevealForbidden) || revealed.RecoveryKey != "" {
		t.Fatalf("reveal after the timeout shortened: key=%t err=%v, want ErrRevealForbidden", revealed.RecoveryKey != "", err)
	}
}

// Lifetimes that cannot be read refuse the reveal, at admission and at the
// re-proof, as a dependency fault.
func TestFileVaultRevealRefusesWhenTheLifetimesCannotBeRead(t *testing.T) {
	f := newRepairFixture(t)
	revealReady(f, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF")
	caller := agedRevealSession(f, time.Minute, 0)
	unreadable := errors.New("settings store down")
	service := NewRevealService(f.h.ApplicationPool(), revealCustody(f))

	useRevealLifetimes(t, 0, 0, unreadable)
	if revealed, _, err := service.RevealInWindow(f.ctx, caller.credentials(), f.device, "device_recovery"); !errors.Is(err, ErrRevealDependency) || revealed.RecoveryKey != "" {
		t.Errorf("window reveal with unreadable lifetimes: key=%t err=%v, want ErrRevealDependency", revealed.RecoveryKey != "", err)
	}

	useRevealLifetimes(t, 30*time.Minute, 12*time.Hour, nil)
	late := service.WithTestHooks(RevealTestHooks{AfterAdmission: func() { useRevealLifetimes(t, 0, 0, unreadable) }})
	if revealed, _, err := late.RevealInWindow(f.ctx, caller.credentials(), f.device, "device_recovery"); !errors.Is(err, ErrRevealDependency) || revealed.RecoveryKey != "" {
		t.Errorf("reveal with lifetimes unreadable after admission: key=%t err=%v, want ErrRevealDependency", revealed.RecoveryKey != "", err)
	}
}

// The response must be published before the session ends, so the publication
// cutoff follows the idle end in force and not only the stored one.
func TestFileVaultRevealPublicationEndsWithTheSession(t *testing.T) {
	f := newRepairFixture(t)
	revealReady(f, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF")
	caller := agedRevealSession(f, time.Hour, 280*time.Second)
	useRevealLifetimes(t, 300*time.Second, 12*time.Hour, nil)
	service := NewRevealService(f.h.ApplicationPool(), revealCustody(f))
	revealed, publication, err := service.RevealInWindow(f.ctx, caller.credentials(), f.device, "device_recovery")
	if err != nil || revealed.RecoveryKey == "" {
		t.Fatalf("reveal 20 seconds before the idle end: %v", err)
	}
	if remaining := time.Until(publication.cutoff); remaining > 20*time.Second {
		t.Fatalf("publication stays open for %s, past the session's idle end", remaining)
	}
}
