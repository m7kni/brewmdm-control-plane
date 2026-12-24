package filevault

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

// revealHookCustody runs a hook after opening, inside the reveal transaction.
type revealHookCustody struct {
	RevealCustody
	after func()
}

func (c revealHookCustody) OpenMDMFileVaultPRKInTx(ctx context.Context, tx pgx.Tx, record, device string, generation int64, sealed brewcrypto.SealedFileVaultSecret) ([]byte, error) {
	out, err := c.RevealCustody.OpenMDMFileVaultPRKInTx(ctx, tx, record, device, generation, sealed)
	if c.after != nil {
		c.after()
	}
	return out, err
}

// revealReady makes the fixture's device an eligible Mac and escrows its first
// key through ingestion with a witness in the live generation, the producer
// path the signed Connect handler drives.
func revealReady(f *repairFixture, prk string) {
	f.t.Helper()
	generation := uuid.New()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET platform='macos',model_family='Mac',authentication_generation=$2 WHERE device_channel_id=$1`, f.device, generation); err != nil {
		f.t.Fatal(err)
	}
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	witness := &mdmboundary.AuthenticationWitness{DeviceChannelID: f.device, EnrolmentID: pgtype.UUID{Bytes: f.enrolment, Valid: true}, Generation: pgtype.UUID{Bytes: generation, Valid: true}}
	if err := f.service.Ingest(f.ctx, tx, IngestInput{DeviceChannelID: f.device, EnrolmentID: f.enrolment, CommandID: f.command("SecurityInfo"), RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true, Secret: SecretResult{CMS: f.cms(prk), CMSPresent: true, DeviceKey: "SERIAL"}, ReceivedAt: time.Now().UTC(), Witness: witness}); err != nil {
		f.t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

// revealCustody is the production custody shape: an instance DEK manager over
// static exact-version key custody (the fixture's ingest manager uses a test
// custody the in-transaction opener refuses as non-static).
func revealCustody(f *repairFixture) *brewcrypto.InstanceDEKManager {
	f.t.Helper()
	var instance string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		f.t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		f.t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(f.h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	return manager
}

type revealCaller struct{ token, csrf []byte }

func revealSession(f *repairFixture) revealCaller {
	f.t.Helper()
	session := uuid.New()
	caller := revealCaller{token: make([]byte, 32), csrf: make([]byte, 32)}
	if _, err := rand.Read(caller.token); err != nil {
		f.t.Fatal(err)
	}
	if _, err := rand.Read(caller.csrf); err != nil {
		f.t.Fatal(err)
	}
	token, csrf := auth.SessionCredentialDigests(caller.token, caller.csrf)
	exec := func(sql string, args ...any) {
		f.t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			f.t.Fatal(err)
		}
	}
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, f.owner, token[:], csrf[:])
	testdb.SignIn(f.ctx, f.t, f.h.MigrationPool(), session)
	return caller
}

func (c revealCaller) credentials() RevealCredentials {
	return RevealCredentials{SessionToken: c.token, CSRFToken: c.csrf, Received: time.Now()}
}

func revealOnce(f *repairFixture, service *RevealService, caller revealCaller) (RevealedKey, error) {
	f.t.Helper()
	revealed, publication, err := service.RevealInWindow(f.ctx, caller.credentials(), f.device, "device_recovery")
	if err == nil && !publication.Open(f.ctx) {
		return RevealedKey{}, ErrRevealForbidden
	}
	return revealed, err
}

func TestFileVaultRevealReturnsNothingWhenCommitFails(t *testing.T) {
	t.Parallel()
	const prk = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF"
	f := newRepairFixture(t)
	revealReady(f, prk)
	caller := revealSession(f)
	service := NewRevealService(f.h.ApplicationPool(), revealCustody(f))
	for _, statement := range []string{
		`CREATE FUNCTION filevault_reveal_commit_failure() RETURNS trigger LANGUAGE plpgsql AS $body$ BEGIN RAISE EXCEPTION 'injected commit failure'; END $body$`,
		`CREATE CONSTRAINT TRIGGER filevault_reveal_commit_failure AFTER UPDATE ON mdm_filevault_status DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION filevault_reveal_commit_failure()`,
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	revealed, err := revealOnce(f, service, caller)
	if !errors.Is(err, ErrRevealDependency) || errors.Is(err, ErrRevealCommitUnknown) || revealed.RecoveryKey != "" {
		t.Fatalf("failed commit returned key=%t err=%v", revealed.RecoveryKey != "", err)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed'`); n != 0 {
		t.Fatalf("failed commit left %d audit rows", n)
	}
	if n := f.count(`SELECT count(*) FROM mdm_filevault_status WHERE device_channel_id=$1 AND revealed_since_rotation`, f.device); n != 0 {
		t.Fatal("failed commit set revealed_since_rotation")
	}
}

// Custody cannot be replaced after the open: the reveal holds the status and
// escrow rows, so a replacing writer cannot land before the reveal commits.
func TestFileVaultRevealRefusesCustodyReplacedAfterOpen(t *testing.T) {
	t.Parallel()
	const prk = "AAAA-BBBB-CCCC-DDDD-EEEE-1111"
	f := newRepairFixture(t)
	revealReady(f, prk)
	caller := revealSession(f)
	var replaceErr error
	custody := revealHookCustody{RevealCustody: revealCustody(f), after: func() {
		tx, err := f.h.MigrationPool().Begin(f.ctx)
		if err != nil {
			replaceErr = err
			return
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		if _, err = tx.Exec(f.ctx, `SET LOCAL lock_timeout='200ms'`); err == nil {
			_, err = tx.Exec(f.ctx, `UPDATE mdm_filevault_status SET current_escrow_id=NULL WHERE device_channel_id=$1`, f.device)
		}
		replaceErr = err
	}}
	service := NewRevealService(f.h.ApplicationPool(), custody)
	revealed, err := revealOnce(f, service, caller)
	var pgErr *pgconn.PgError
	if !errors.As(replaceErr, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("a replacing writer was not held off by the reveal: %v", replaceErr)
	}
	if err != nil || revealed.RecoveryKey != prk {
		t.Fatalf("reveal = key %t, %v", revealed.RecoveryKey == prk, err)
	}
}

func TestFileVaultRevealBurstRaisesOneNoticeAtThreshold(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	revealReady(f, "AAAA-BBBB-CCCC-DDDD-EEEE-5555")
	caller := revealSession(f)
	service := NewRevealService(f.h.ApplicationPool(), revealCustody(f))
	threshold := int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)
	bursts := func() int {
		return f.count(`SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.reveal-burst'`)
	}
	for i := 1; i <= threshold+1; i++ {
		revealed, err := revealOnce(f, service, caller)
		if err != nil || !strings.HasPrefix(revealed.RecoveryKey, "AAAA-") {
			t.Fatalf("reveal %d: %v", i, err)
		}
		want := 0
		if i >= threshold {
			want = 1
		}
		if n := bursts(); n != want {
			t.Fatalf("after %d reveals bursts=%d want %d", i, n, want)
		}
	}
}
