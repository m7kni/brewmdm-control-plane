package mdmcommandsuite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func settingsWaitForPID(ctx context.Context, t *testing.T, h *testdb.Harness, name string, blocker int) int {
	t.Helper()
	for {
		var pid int
		err := h.AdminPool().QueryRow(ctx, `SELECT pid FROM pg_stat_activity WHERE application_name=$1 AND $2=ANY(pg_blocking_pids(pid))`, name, blocker).Scan(&pid)
		if err == nil {
			return pid
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no observed PG wait for %s behind %d: %v", name, blocker, err)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Both public services use real authority and target transactions. A receipt
// barrier holds the winner after those locks, making the other arrival causal.
func TestMDMSettingsCommandsSerializeWithProfileMutationBothOrders(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"settings", "profile"} {
		t.Run(first, func(t *testing.T) {
			_, _, _, h := settingsCommandsRouter(t)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			service, session, settingsName := settingsNamedService(ctx, t, h)
			config := h.ApplicationPool().Config()
			profileName := "settings-profile-" + uuid.NewString()
			config.ConnConfig.RuntimeParams["application_name"] = profileName
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			validator, err := profiles.NewValidator(4096)
			if err != nil {
				t.Fatal(err)
			}
			profileService, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
			if err != nil {
				t.Fatal(err)
			}
			settingsKey, profileKey := "settings-concurrent-key-0001", "settings-profile-concurrent-key-0001"
			settingsDigest := sha256.Sum256([]byte("brewmdm.mdm-settings-commands/v1:" + session.UserID + ":" + settingsKey))
			profileDigest := sha256.Sum256(append([]byte("brewmdm.mdm-profile-removal-idempotency/v1\x00"), []byte(profileKey)...))
			lock := "brewmdm.mdm-settings-receipt/v1:" + hex.EncodeToString(settingsDigest[:])
			firstName, secondName := settingsName, profileName
			if first == "profile" {
				lock = hex.EncodeToString(profileDigest[:])
				firstName, secondName = profileName, settingsName
			}
			barrier, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = barrier.Rollback(ctx) }()
			var barrierPID int
			if err = barrier.QueryRow(ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(hashtextextended($1,0))`, lock).Scan(&barrierPID); err != nil {
				t.Fatal(err)
			}
			settingsDone, profileDone := make(chan error, 1), make(chan error, 1)
			startSettings := func() {
				go func() {
					off := false
					_, e := service.Enqueue(ctx, session, uuid.MustParse(settingsTestEnrolment), settings.Request{Command: "Settings", Item: "DataRoaming", Enabled: &off}, settingsKey)
					settingsDone <- e
				}()
			}
			startProfile := func() {
				go func() {
					_, e := profileService.Remove(ctx, session, settingsTestEnrolment, "com.example.concurrent-profile", profileKey)
					profileDone <- e
				}()
			}
			var before int64
			if err = h.AdminPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if first == "settings" {
				startSettings()
			} else {
				startProfile()
			}
			winnerPID := settingsWaitForPID(ctx, t, h, firstName, barrierPID)
			if first == "settings" {
				startProfile()
			} else {
				startSettings()
			}
			loserPID := settingsWaitForPID(ctx, t, h, secondName, winnerPID)
			var ownsTarget bool
			if err = h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND granted AND objsubid=1 AND classid=((hashtextextended($2,0)>>32)&4294967295)::oid AND objid=(hashtextextended($2,0)&4294967295)::oid)`, loserPID, "brewmdm.mdm-device-channel/v1:settings-device").Scan(&ownsTarget); err != nil {
				t.Fatal(err)
			}
			// Release the winner before awaiting the authority-blocked peer.
			if err = barrier.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = <-settingsDone; err != nil {
				t.Fatalf("Settings: %v", err)
			}
			if err = <-profileDone; err != nil {
				t.Fatalf("profile: %v", err)
			}
			var after int64
			if err = h.AdminPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if ownsTarget || before != after {
				t.Fatalf("loser owns target=%v deadlocks=%d", ownsTarget, after-before)
			}
			var commands, queue, settingsReceipts, profileReceipts, audits, outbox int
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_enrolment_queue WHERE state='queued'),(SELECT count(*) FROM mdm_settings_command_receipts),(SELECT count(*) FROM mdm_profile_removal_receipts),(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events)`).Scan(&commands, &queue, &settingsReceipts, &profileReceipts, &audits, &outbox); err != nil {
				t.Fatal(err)
			}
			if commands != 2 || queue != 2 || settingsReceipts != 1 || profileReceipts != 1 || audits != 2 || outbox != 2 {
				t.Fatalf("serialized effects=%d/%d/%d/%d/%d/%d", commands, queue, settingsReceipts, profileReceipts, audits, outbox)
			}
		})
	}
}
