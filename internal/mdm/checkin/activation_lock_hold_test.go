package checkin

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

// setEnrolmentLock saves the setting as a stored row. The key is spelled out
// because the database admits a request by the same literal.
func setEnrolmentLock(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) {
	t.Helper()
	if _, err := graph.f.h.MigrationPool().Exec(ctx, `WITH owner AS (
			INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id), assigned AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM owner
		) INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
		SELECT 'mdm.ade.activationLock','true'::jsonb,1,id,$2,clock_timestamp() FROM owner`, uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
}

// admitEnrolmentLock stores an unanswered request for the enrolment, as the
// admission commits it. The envelope is inert.
func admitEnrolmentLock(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID) uuid.UUID {
	t.Helper()
	code, confirmation := uuid.New(), uuid.New()
	err := pgx.BeginFunc(ctx, graph.f.h.AdminPool(), func(tx pgx.Tx) error {
		// The ADE token custody row the code names is outside this test.
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_activation_lock_server_codes
			(id,device_channel_id,enrolment_id,authentication_generation,product_family,ade_server_id,ade_credential_version,
			 serial_number,org_device_id,listing_generation,linkage_generation,authority_kind,setting_revision,
			 dek_generation,aad_version,nonce,ciphertext,tag,sealed_at)
			SELECT $1,d.device_channel_id,e.id,d.authentication_generation,'iPad','inert-ade',gen_random_uuid(),
			 'inert-serial','inert-org-device',1,1,'setting',1,1,1,$3,'\x01',$4,clock_timestamp()
			FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, code, enrolment, make([]byte, 12), make([]byte, 16)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO mdm_activation_lock_server_attempts(confirmation_id,server_code_id,admitted_at) VALUES($1,$2,clock_timestamp())`, confirmation, code)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return confirmation
}

func settleEnrolmentLock(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, confirmation uuid.UUID, outcome string) {
	t.Helper()
	var settled bool
	if err := graph.f.h.ApplicationPool().QueryRow(ctx, `SELECT mdm_activation_lock_server_attempt_settle($1,$2)`, confirmation, outcome).Scan(&settled); err != nil || !settled {
		t.Fatalf("settle %s: settled=%v err=%v", outcome, settled, err)
	}
}

func requireEnrolmentLockOutcome(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID, want string) {
	t.Helper()
	var got string
	if err := graph.f.h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(mdm_activation_lock_enrolment_outcome($1),'')`, enrolment).Scan(&got); err != nil || got != want {
		t.Fatalf("recorded outcome = %q, %v, want %q", got, err, want)
	}
}

func sweepHeldRelease(ctx context.Context, t *testing.T, sweeper *HeldReleaseSweeper) {
	t.Helper()
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
}

// #4378: with the setting on, an iPad with every profile in place is not
// released until its Activation Lock request has an outcome, whichever of the
// TokenUpdate, the poll and the sweep looks. The hold limit still releases it.
func TestADEReleaseWaitsForTheEnrolmentLock(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, platform string, on bool) (context.Context, *ownedCheckinGraph, uuid.UUID, *HeldReleaseSweeper) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		t.Cleanup(cancel)
		graph, enrolment := newProfileHoldGraph(ctx, t, profileHoldPlatforms[platform], false)
		if on {
			setEnrolmentLock(ctx, t, graph)
		}
		sendAwaiting(ctx, t, graph, "awaiting")
		return ctx, graph, enrolment, NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, false)
	}
	for _, outcome := range []string{"enabled", "refused", "unknown"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, graph, enrolment, sweeper := setup(t, "iPad", true)
			requireDeviceConfigured(ctx, t, graph, 0, "TokenUpdate before the lock request")
			pollHeldRelease(ctx, t, graph, enrolment)
			sweepHeldRelease(ctx, t, sweeper)
			requireDeviceConfigured(ctx, t, graph, 0, "poll and sweep before the lock request")
			requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "pending")
			confirmation := admitEnrolmentLock(ctx, t, graph, enrolment)
			pollHeldRelease(ctx, t, graph, enrolment)
			sweepHeldRelease(ctx, t, sweeper)
			requireDeviceConfigured(ctx, t, graph, 0, "lock request without an answer")
			settleEnrolmentLock(ctx, t, graph, confirmation, outcome)
			sweepHeldRelease(ctx, t, sweeper)
			requireDeviceConfigured(ctx, t, graph, 1, "lock request answered")
			requireEnrolmentLockOutcome(ctx, t, graph, enrolment, outcome)
		})
	}
	for name, requested := range map[string]bool{"limit before a request": false, "limit during a request": true} {
		t.Run(name, func(t *testing.T) {
			ctx, graph, enrolment, sweeper := setup(t, "iPad", true)
			requireDeviceConfigured(ctx, t, graph, 0, "TokenUpdate before the lock request")
			var confirmation uuid.UUID
			if requested {
				confirmation = admitEnrolmentLock(ctx, t, graph, enrolment)
			}
			backdateHold(ctx, t, graph, enrolment, 31*time.Minute)
			sweepHeldRelease(ctx, t, sweeper)
			requireDeviceConfigured(ctx, t, graph, 1, "hold limit")
			// The timeout event names unmet profiles, and none was unmet.
			if events := releaseTimeoutEvents(ctx, t, graph, enrolment); len(events) != 0 {
				t.Fatalf("lock timeout recorded unmet profiles: %+v", events)
			}
			if !requested {
				requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "unavailable")
				return
			}
			requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "pending")
			settleEnrolmentLock(ctx, t, graph, confirmation, "enabled")
			requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "enabled")
		})
	}
	t.Run("Mac", func(t *testing.T) {
		ctx, graph, enrolment, _ := setup(t, "macOS", true)
		requireDeviceConfigured(ctx, t, graph, 1, "Mac with the setting on")
		requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "")
	})
	t.Run("setting off", func(t *testing.T) {
		ctx, graph, enrolment, _ := setup(t, "iPad", false)
		requireDeviceConfigured(ctx, t, graph, 1, "iPad with the setting off")
		requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "")
	})
}

// A release made with the setting off stays a release. Turning the setting on
// afterwards neither reports a lock for the device nor holds a second release
// when the first one expired unsent.
func TestADEReleaseBeforeTheEnrolmentLockSettingStands(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, enrolment := newProfileHoldGraph(ctx, t, profileHoldPlatforms["iPad"], false)
	sendAwaiting(ctx, t, graph, "awaiting")
	requireDeviceConfigured(ctx, t, graph, 1, "released with the setting off")
	setEnrolmentLock(ctx, t, graph)
	requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "")
	if _, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_queue q SET state='parked',parked_at=clock_timestamp(),park_reason='expired'
		FROM mdm_commands c WHERE c.id=q.command_id AND q.enrolment_id=$1 AND c.request_type='DeviceConfigured'`, enrolment); err != nil {
		t.Fatal(err)
	}
	requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "")
	sweepHeldRelease(ctx, t, NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, false))
	requireDeviceConfigured(ctx, t, graph, 2, "replacement for the expired release")
	requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "")
}

// The same for a device that arrives by managed migration: with its setup
// complete it still waits for the lock, and its own limit releases it as
// incomplete.
func TestADEMigrationReleaseWaitsForTheEnrolmentLock(t *testing.T) {
	t.Parallel()
	for name, answered := range map[string]bool{"answered": true, "limit": false} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, profileStore := newMigrationConnectGraph(t)
			worker := layercompose.NewWorker(graph.f.pool, profileStore, nil)
			t.Cleanup(func() { _ = worker.Close() })
			sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, true)
			assignment := seedOwnedADEAssignmentWithReplay(t, graph, time.Now().Add(time.Hour), []string{"SERIAL"}, migrationPhoneReplay)
			seedOwnedIssuedBridge(t, graph, assignment, graph.f.cert)
			requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel, "SerialNumber": "SERIAL", "ProductName": "iPhone17,1", "OSVersion": "27.0"}, http.StatusOK)
			setEnrolmentLock(ctx, t, graph)
			sendAwaiting(ctx, t, graph, "migration")
			enrolment, _ := readADEBit(ctx, t, graph)
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			sweepHeldRelease(ctx, t, sweeper)
			assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")
			if answered {
				settleEnrolmentLock(ctx, t, graph, admitEnrolmentLock(ctx, t, graph, enrolment), "enabled")
				sweepHeldRelease(ctx, t, sweeper)
				assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "ready", "")
				requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "enabled")
				return
			}
			backdateHold(ctx, t, graph, enrolment, 16*time.Minute)
			sweepHeldRelease(ctx, t, sweeper)
			assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "incomplete", "")
			requireEnrolmentLockOutcome(ctx, t, graph, enrolment, "unavailable")
		})
	}
}
