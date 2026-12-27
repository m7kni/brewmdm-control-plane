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
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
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

// Issue #84 AC8: FileVault recovery key reveal remains fleet-wide. A fleet-wide
// custom role holding device-secrets.reveal and fleet.read succeeds inside its
// fresh step-up window (and fails when stale), while a group-limited custom
// holder is refused even when the group covers the Mac's enrolment.
func TestFileVaultRevealRemainsFleetWideForCustomRoles(t *testing.T) {
	t.Parallel()
	const prk = "AAAA-BBBB-CCCC-DDDD-EEEE-7777"
	f := newRepairFixture(t)
	revealReady(f, prk)
	service := NewRevealService(f.h.ApplicationPool(), revealCustody(f))

	groupID := uuid.New()
	if err := pgx.BeginFunc(f.ctx, f.h.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'FileVault group',1,$2,clock_timestamp(),clock_timestamp())`, groupID, f.owner); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'FileVault group',$2,$3,clock_timestamp())`, groupID, make([]byte, 32), f.owner); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, groupID, f.enrolment)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	seedCustom := func(name string, limitGroup uuid.UUID, fresh bool) revealCaller {
		t.Helper()
		roleID, userID, sid := uuid.New(), uuid.New(), uuid.New()
		caller := revealCaller{token: make([]byte, 32), csrf: make([]byte, 32)}
		if _, err := rand.Read(caller.token); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(caller.csrf); err != nil {
			t.Fatal(err)
		}
		tok, csrf := auth.SessionCredentialDigests(caller.token, caller.csrf)
		if err := pgx.BeginFunc(f.ctx, f.h.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(f.ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, roleID, name+"-"+roleID.String()[:8], f.owner); err != nil {
				return err
			}
			for _, cap := range []authz.Capability{authz.FleetRead, authz.DeviceSecretsReveal} {
				if _, err := tx.Exec(f.ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, string(cap)); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(f.ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited,custom_role_id) SELECT id,$2,false,$3 FROM person`, userID, string(authz.Custom), roleID); err != nil {
				return err
			}
			if limitGroup != uuid.Nil {
				if _, err := tx.Exec(f.ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, userID, f.owner); err != nil {
					return err
				}
				if _, err := tx.Exec(f.ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES((SELECT id FROM access_assignments WHERE user_id=$1),$2)`, userID, limitGroup); err != nil {
					return err
				}
			}
			freshExpr := `clock_timestamp()`
			if !fresh {
				freshExpr = `clock_timestamp()-interval '1 hour'`
			}
			_, err := tx.Exec(f.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,`+freshExpr+`,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sid, userID, tok[:], csrf[:])
			return err
		}); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(f.ctx, f.t, f.h.MigrationPool(), sid)
		return caller
	}

	scoped := seedCustom("Scoped secrets", groupID, true)
	if got, err := revealOnce(f, service, scoped); !errors.Is(err, ErrRevealForbidden) || got.RecoveryKey != "" {
		t.Fatalf("scoped custom role FileVault reveal = key:%t err:%v, want forbidden", got.RecoveryKey != "", err)
	}
	staleFleet := seedCustom("Stale fleet secrets", uuid.Nil, false)
	if got, err := revealOnce(f, service, staleFleet); !errors.Is(err, ErrRevealForbidden) || got.RecoveryKey != "" {
		t.Fatalf("stale fleet custom role FileVault reveal = key:%t err:%v, want forbidden", got.RecoveryKey != "", err)
	}
	freshFleet := seedCustom("Fresh fleet secrets", uuid.Nil, true)
	if got, err := revealOnce(f, service, freshFleet); err != nil || got.RecoveryKey != prk {
		t.Fatalf("fresh fleet custom role FileVault reveal = match:%t err:%v", got.RecoveryKey == prk, err)
	}
}
