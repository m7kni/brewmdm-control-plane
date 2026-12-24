package mdmcommandsuite

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
)

func TestMDMSettingsCommandsSerializeWithRetirementBothOrders(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"settings", "retirement"} {
		t.Run(first, func(t *testing.T) {
			_, _, _, h := settingsCommandsRouter(t)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			service, session, settingsName := settingsNamedService(ctx, t, h)
			// Real, local certificate provenance for the retirement collaborator; no
			// signer endpoint, Apple service or deployment is used by Retire.
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			certificate, lineage := sha256.Sum256(der), sha256.Sum256([]byte("settings-retirement-lineage"))
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, []any{lineage[:]}},
				{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{lineage[:]}},
				{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,'settings-device',clock_timestamp()+interval '1 hour')`, []any{certificate[:], der}},
				{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{certificate[:], lineage[:]}},
				{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('settings-device',$1)`, []any{certificate[:]}},
			} {
				if _, err = h.ApplicationPool().Exec(ctx, q.sql, q.args...); err != nil {
					t.Fatal(err)
				}
			}
			config := h.ApplicationPool().Config()
			retirementName := "settings-retire-" + uuid.NewString()
			config.ConnConfig.RuntimeParams["application_name"] = retirementName
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			retireService, err := enrolmentlife.New(enrolmentlife.Config{Pool: pool, Audit: audit.NewPostgresAppender(), Custody: &onboarding.PostgresCustody{}, Signer: &onboarding.SigningClient{}, SigningChain: []*x509.Certificate{cert}, Topic: "com.apple.mgmt.test"})
			if err != nil {
				t.Fatal(err)
			}
			enrolment := uuid.MustParse(settingsTestEnrolment)
			digest, fingerprint := enrolmentlife.Digests("settings-retire-concurrency", &enrolment)
			retirement := enrolmentlife.RetirementRequest{IssueRequest: enrolmentlife.IssueRequest{OwnerUserID: uuid.MustParse(session.UserID), SessionID: uuid.MustParse(session.ID), IdempotencyDigest: digest, RequestFingerprint: fingerprint}, EnrolmentID: enrolment}
			settingsKey := "settings-retire-key-0001"
			settingsDigest := sha256.Sum256([]byte("brewmdm.mdm-settings-commands/v1:" + session.UserID + ":" + settingsKey))
			lock := "brewmdm.mdm-settings-receipt/v1:" + hex.EncodeToString(settingsDigest[:])
			firstName, secondName := settingsName, retirementName
			if first == "retirement" {
				lock = "brewmdm.mdm-enrolment-retire/v1:" + hex.EncodeToString(digest[:])
				firstName, secondName = retirementName, settingsName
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
			settingsDone, retireDone := make(chan error, 1), make(chan error, 1)
			startSettings := func() {
				go func() {
					off := false
					_, e := service.Enqueue(ctx, session, enrolment, settings.Request{Command: "Settings", Item: "DataRoaming", Enabled: &off}, settingsKey)
					settingsDone <- e
				}()
			}
			startRetire := func() { go func() { _, e := retireService.Retire(ctx, retirement); retireDone <- e }() }
			var before int64
			if err = h.AdminPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if first == "settings" {
				startSettings()
			} else {
				startRetire()
			}
			winnerPID := settingsWaitForPID(ctx, t, h, firstName, barrierPID)
			if first == "settings" {
				startRetire()
			} else {
				startSettings()
			}
			loserPID := settingsWaitForPID(ctx, t, h, secondName, winnerPID)
			var ownsTarget bool
			if err = h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND granted AND objsubid=1 AND classid=((hashtextextended($2,0)>>32)&4294967295)::oid AND objid=(hashtextextended($2,0)&4294967295)::oid)`, loserPID, "brewmdm.mdm-device-channel/v1:settings-device").Scan(&ownsTarget); err != nil {
				t.Fatal(err)
			}
			if err = barrier.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			settingsErr, retireErr := <-settingsDone, <-retireDone
			if retireErr != nil {
				t.Fatalf("retirement=%v", retireErr)
			}
			if first == "settings" && settingsErr != nil || first == "retirement" && !errors.Is(settingsErr, settings.ErrConflict) {
				t.Fatalf("Settings after %s=%v", first, settingsErr)
			}
			var after int64
			if err = h.AdminPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if ownsTarget || before != after {
				t.Fatalf("loser owns target=%v deadlocks=%d", ownsTarget, after-before)
			}
			var commands, parked, settingsReceipts, retireReceipts, archived, audits, outbox int
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_enrolment_queue WHERE state='parked' AND park_reason='enrolment-retired'),(SELECT count(*) FROM mdm_settings_command_receipts),(SELECT count(*) FROM mdm_enrolment_retirement_receipts),(SELECT count(*) FROM mdm_issued_access_rights_archive),(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events)`).Scan(&commands, &parked, &settingsReceipts, &retireReceipts, &archived, &audits, &outbox); err != nil {
				t.Fatal(err)
			}
			want := 0
			if first == "settings" {
				want = 1
			}
			if commands != want || parked != want || settingsReceipts != want || retireReceipts != 1 || archived != 1 || audits != want+1 || outbox != want+1 {
				t.Fatalf("lifecycle effects=%d/%d/%d/%d/%d/%d/%d", commands, parked, settingsReceipts, retireReceipts, archived, audits, outbox)
			}
		})
	}
}
