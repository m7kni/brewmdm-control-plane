package checkin

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
)

// These are actual SERVICE-owner contention proofs. The separate all-sites
// test supplies signed HTTP; this test does not claim an end-to-end signed
// negative-selector graph merely because its owner is the same concrete type.
func TestOwnedEscrowSelectorsChangeAfterObservedWait(t *testing.T) {
	t.Parallel()
	for _, which := range []string{"bootstrap-absent-becomes-present", "RTS-new-preferred-plan"} {
		t.Run(which, func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			requireSignedStatus(f.ctx, t, graph.transport, raceAuthenticate(f.channel), 200)
			requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "wait"), 200)
			var id uuid.UUID
			if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if which == "RTS-new-preferred-plan" {
				if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0' WHERE device_channel_id=$1`, f.channel); err != nil {
					t.Fatal(err)
				}
				if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ade=true,supervised=true WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
				old := f.plan(t, id, nil, false)
				if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET state='voided',terminal_at=clock_timestamp() WHERE id=$1`, old); err != nil {
					t.Fatal(err)
				}
			}
			// Preseal fixture input BEFORE the actual owner takes its one connection.
			record := escrowRecordID("bootstrap", f.channel)
			appeared, err := f.manager.SealEndpointSecret(f.ctx, record.String(), []byte("appeared-after-prepare"))
			if err != nil {
				t.Fatal(err)
			}
			blocker, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(f.ctx) }()
			if err = mdmboundary.LockDeviceChannel(f.ctx, blocker, f.channel); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			type result struct {
				body []byte
				err  error
			}
			done := make(chan result, 1)
			go func() {
				var body []byte
				var err error
				if which == "bootstrap-absent-becomes-present" {
					body, err = graph.service.GetBootstrapTokenWithCertificate(ctx, f.cert, &mdm.GetBootstrapToken{Enrollment: mdm.Enrollment{UDID: f.channel}})
				} else {
					body, err = graph.service.ReturnToServiceWithCertificate(ctx, f.cert, &ReturnToServiceRequest{UDID: f.channel})
				}
				done <- result{body, err}
			}()
			waitChannelWait(t, f.h, contenderReturned("signed request", done))
			var newPlan uuid.UUID
			if which == "bootstrap-absent-becomes-present" {
				if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,'bootstrap',1,1,$3,$4,$5)`, record, f.channel, appeared.Nonce, appeared.Ciphertext, appeared.Tag); err != nil {
					t.Fatal(err)
				}
			} else {
				newPlan = f.plan(t, id, nil, false)
			}
			if err = blocker.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-done:
				defer clear(got.body)
				if got.err == nil || len(got.body) != 0 {
					t.Fatalf("changed selector accepted or returned tentative bytes: err=%v bytes=%d", got.err, len(got.body))
				}
			case <-ctx.Done():
				t.Fatal("owner did not leave observed channel wait")
			}
			if which == "RTS-new-preferred-plan" {
				var unchanged bool
				if err = f.pool.QueryRow(f.ctx, `SELECT state='approved' AND terminal_at IS NULL FROM mdm_return_to_service_plans WHERE id=$1`, newPlan).Scan(&unchanged); err != nil || !unchanged {
					t.Fatal("stale owner consumed or deleted new preferred plan", err)
				}
			}
		})
	}
}
