package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	nanomdm "github.com/micromdm/nanomdm/mdm"
)

func escrowExec(ctx context.Context, t *testing.T, tx pgx.Tx, sql string, args ...any) {
	t.Helper()
	if _, err := tx.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

// Observe a real PG lock wait, not a scheduler sleep or a proxy channel. The
// preparing pool has exactly one connection, already held by this transaction.
// early names the consumer's result channel so a consumer that returns first fails
// at once; the wait has no fixed window (see awaitLockState).
func awaitEscrowLock(t *testing.T, f *escrowFixture, pid uint32, early ...func() string) {
	t.Helper()
	awaitLockState(f.ctx, t, "an actual PostgreSQL lock wait", early, func(ctx context.Context) (bool, error) {
		var waiting bool
		err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')`, pid).Scan(&waiting)
		return waiting, err
	})
}

func TestEscrowPreparationSelectorsAfterEnvelopeWait(t *testing.T) {
	t.Parallel()
	// Each case changes a real persisted selector while the preparation consumer
	// is blocked. A generic SQL-error/cancel refusal is not accepted as stale.
	for _, name := range []string{"enrolment-absent-to-present", "bootstrap-absent-to-present", "bootstrap-row-identity", "authentication-generation", "association-absent", "identity-revocation", "envelope-revision", "enrolment-checked-out", "retired-channel", "retired-lineage"} {
		t.Run(name, func(t *testing.T) {
			f := newEscrowFixture(t)
			id := uuid.Nil
			if name == "enrolment-checked-out" || name == "retired-channel" || name == "retired-lineage" {
				id = f.enrol(t)
			}
			if name != "bootstrap-absent-to-present" {
				f.storeBootstrap(t, []byte("synthetic-wait-material"))
			}
			g, err := f.p.prepareGetBootstrap(f.ctx, f.cert.Raw, &nanomdm.GetBootstrapToken{Enrollment: nanomdm.Enrollment{UDID: f.channel}})
			if err != nil {
				t.Fatal(err)
			}
			defer g.close()
			alias := g.material.bootstrap
			record := escrowRecordID("bootstrap", f.channel)
			sealed, err := f.manager.SealEndpointSecret(f.ctx, record.String(), []byte("synthetic-new-material"))
			if err != nil {
				t.Fatal(err)
			}
			hold, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(f.ctx) }()
			escrowExec(f.ctx, t, hold, `SELECT singleton FROM instance_dek_envelopes WHERE singleton FOR UPDATE`)
			pidCh := make(chan uint32, 1)
			result := make(chan error, 1)
			go func() {
				tx, e := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
				if e != nil {
					result <- e
					return
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				pidCh <- tx.Conn().PgConn().PID()
				if e = lockEscrowEnvelope(f.ctx, tx, &g.preparedEscrow); e == nil {
					e = compareBootstrapLocked(f.ctx, tx, g)
				}
				result <- e
			}()
			var pid uint32
			select {
			case pid = <-pidCh:
			case e := <-result:
				t.Fatal("consumer did not start", e)
			case <-f.ctx.Done():
				t.Fatal(f.ctx.Err())
			}
			awaitEscrowLock(t, f, pid, contenderReturned("consumer", result))
			switch name {
			case "enrolment-absent-to-present":
				escrowExec(f.ctx, t, hold, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, uuid.New(), f.channel)
			case "bootstrap-absent-to-present":
				escrowExec(f.ctx, t, hold, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,'bootstrap',1,1,$3,$4,$5)`, record, f.channel, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
			case "bootstrap-row-identity":
				escrowExec(f.ctx, t, hold, `UPDATE mdm_device_escrow SET id=$1 WHERE device_channel_id=$2 AND token_kind='bootstrap'`, uuid.New(), f.channel)
			case "authentication-generation":
				escrowExec(f.ctx, t, hold, `UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=$2`, uuid.New(), f.channel)
			case "association-absent":
				escrowExec(f.ctx, t, hold, `DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id=$1`, f.channel)
			case "identity-revocation":
				digest := sha256.Sum256(f.cert.Raw)
				escrowExec(f.ctx, t, hold, `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`, digest[:])
			case "envelope-revision":
				escrowExec(f.ctx, t, hold, `UPDATE instance_dek_envelopes SET envelope_revision=envelope_revision+1 WHERE singleton`)
			case "enrolment-checked-out":
				escrowExec(f.ctx, t, hold, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, id)
			case "retired-channel", "retired-lineage":
				actor, receipt := uuid.New(), uuid.New()
				d := sha256.Sum256([]byte(uuid.NewString()))
				escrowExec(f.ctx, t, hold, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor)
				escrowExec(f.ctx, t, hold, `INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$2,$4,$5,clock_timestamp(),1,1,1,0)`, receipt, d[:], actor, id, f.channel)
				if name == "retired-channel" {
					escrowExec(f.ctx, t, hold, `INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES($1,$2,clock_timestamp())`, f.channel, receipt)
				} else {
					digest := sha256.Sum256(f.cert.Raw)
					escrowExec(f.ctx, t, hold, `INSERT INTO mdm_retired_profile_lineages(challenge_sha256,retirement_id,retired_at) SELECT challenge_sha256,$1,clock_timestamp() FROM mdm_issued_profile_identities WHERE certificate_sha256=$2`, receipt, digest[:])
				}
			}
			if err = hold.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-result:
				requireEscrowStale(t, err)
			case <-f.ctx.Done():
				t.Fatal("compare did a late pool fetch or failed to resume")
			}
			if !g.material.closed.Load() || !bytes.Equal(alias, make([]byte, len(alias))) {
				t.Fatal("changed selector retained operation plaintext")
			}
		})
	}
}

func TestEscrowPreparationRTSWholeChoiceAndNegativeWitnesses(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"no-plan-new-plan", "no-wifi-new-wifi", "optional-bootstrap-absent-to-present", "new-preferred-plan", "channel-wait", "plan-row-wait"} {
		t.Run(name, func(t *testing.T) {
			f := newEscrowFixture(t)
			id := f.enrol(t)
			oldPlan := uuid.Nil
			if name != "no-plan-new-plan" {
				oldPlan = f.plan(t, id, nil, true)
			}
			r, err := f.p.prepareRTS(f.ctx, f.cert.Raw, &ReturnToServiceRequest{UDID: f.channel})
			if err != nil {
				t.Fatal(err)
			}
			defer r.close()
			// Unchanged negative witnesses must actually compare successfully first.
			control := f.tx(t, pgx.ReadCommitted)
			if err = lockEscrowEnvelope(f.ctx, control, &r.preparedEscrow); err != nil {
				t.Fatal(err)
			}
			if err = compareRTSLocked(f.ctx, control, r); err != nil {
				t.Fatal("unchanged negative selector refused", err)
			}
			_ = control.Rollback(f.ctx)
			// A receipt cannot be silently rebound after the control transaction ends.
			r.close()
			r, err = f.p.prepareRTS(f.ctx, f.cert.Raw, &ReturnToServiceRequest{UDID: f.channel})
			if err != nil {
				t.Fatal(err)
			}
			defer r.close()
			hold, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(f.ctx) }()
			switch name {
			case "channel-wait":
				if err = mdmboundary.LockDeviceChannel(f.ctx, hold, f.channel); err != nil {
					t.Fatal(err)
				}
			case "plan-row-wait":
				escrowExec(f.ctx, t, hold, `SELECT id FROM mdm_return_to_service_plans WHERE id=$1 FOR UPDATE`, oldPlan)
			default:
				escrowExec(f.ctx, t, hold, `SELECT singleton FROM instance_dek_envelopes WHERE singleton FOR UPDATE`)
			}
			result := make(chan error, 1)
			pidCh := make(chan uint32, 1)
			go func() {
				tx, e := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
				if e != nil {
					result <- e
					return
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				pidCh <- tx.Conn().PgConn().PID()
				if name == "channel-wait" {
					e = mdmboundary.LockDeviceChannel(f.ctx, tx, f.channel)
				}
				if e == nil {
					e = lockEscrowEnvelope(f.ctx, tx, &r.preparedEscrow)
				}
				if e == nil && name == "plan-row-wait" {
					_, e = mdmdb.New(tx).GetMDMReturnToServicePlanForUpdate(f.ctx, mdmdb.GetMDMReturnToServicePlanForUpdateParams{EnrolmentID: pgconv.UUID(id), DeviceChannelID: f.channel})
				}
				if e == nil {
					e = compareRTSLocked(f.ctx, tx, r)
				}
				result <- e
			}()
			var pid uint32
			select {
			case pid = <-pidCh:
			case e := <-result:
				t.Fatal("consumer did not start", e)
			case <-f.ctx.Done():
				t.Fatal(f.ctx.Err())
			}
			awaitEscrowLock(t, f, pid, contenderReturned("consumer", result))
			switch name {
			case "no-plan-new-plan":
				f.plan(t, id, nil, true)
			case "no-wifi-new-wifi":
				// An unexpected Wi-Fi row must invalidate even a plan whose declared digest
				// remains absent; preparation does not repair or adopt that new dependency.
				record := rtsWiFiRecordID(oldPlan)
				escrowExec(f.ctx, t, hold, `INSERT INTO mdm_return_to_service_wifi(plan_id,record_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,1,1,decode(repeat('00',12),'hex'),'x',decode(repeat('00',16),'hex'))`, oldPlan, record)
			case "optional-bootstrap-absent-to-present":
				record := escrowRecordID("bootstrap", f.channel)
				escrowExec(f.ctx, t, hold, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,'bootstrap',1,1,decode(repeat('00',12),'hex'),'x',decode(repeat('00',16),'hex'))`, record, f.channel)
			case "new-preferred-plan":
				// Keep the old row (now terminal), then add the newly preferred approval.
				// Looking up oldPlan still succeeds and is therefore not a valid compare.
				escrowExec(f.ctx, t, hold, `UPDATE mdm_return_to_service_plans SET state='revoked',terminal_at=clock_timestamp() WHERE id=$1`, oldPlan)
				escrowExec(f.ctx, t, hold, `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,approved_at,expires_at,app_preservation) SELECT $1,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,statement_timestamp(),statement_timestamp()+interval '1 hour',app_preservation FROM mdm_return_to_service_plans WHERE id=$2`, uuid.New(), oldPlan)
			case "channel-wait":
				escrowExec(f.ctx, t, hold, `UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=$2`, uuid.New(), f.channel)
			case "plan-row-wait":
				escrowExec(f.ctx, t, hold, `UPDATE mdm_return_to_service_plans SET state='revoked',terminal_at=clock_timestamp() WHERE id=$1`, oldPlan)
			}
			if err = hold.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-result:
				requireEscrowStale(t, err)
			case <-f.ctx.Done():
				t.Fatal("compare did a late pool fetch or failed to resume")
			}
			if !r.material.closed.Load() {
				t.Fatal("stale RTS handle remained open")
			}
		})
	}
}
