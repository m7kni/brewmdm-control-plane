package checkin

import (
	"bytes"
	"context"
	"testing"
	"time"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

func TestOwnedSignedBootstrapAbsenceChangesAfterObservedWait(t *testing.T) {
	f := newPolicyFixture(t)
	transport, _, _ := f.device(t, "bootstrap-negative-wait")
	record := escrowRecordID("bootstrap", "bootstrap-negative-wait")
	plain := []byte("appeared-after-signed-bootstrap-preparation")
	sealed, err := f.custody.SealEndpointSecret(f.ctx, record.String(), plain)
	if err != nil {
		t.Fatal(err)
	}
	var pid uint32
	if err = f.service.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	holder, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(f.ctx) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, holder, "bootstrap-negative-wait"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
	defer cancel()
	done := make(chan signedReply, 1)
	message := map[string]any{"MessageType": "GetBootstrapToken", "UDID": "bootstrap-negative-wait"}
	go func() { done <- runSignedCheckin(ctx, transport, message) }()
	awaitOwnedPIDWait(f.ctx, t, f.h, pid, "pg_advisory_xact_lock", contenderReturned("signed request", done))
	if _, err = holder.Exec(f.ctx, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,'bootstrap-negative-wait','bootstrap',1,1,$2,$3,$4)`, record, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		t.Fatal(err)
	}
	if err = holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-done:
		requirePolicyEmpty(t, reply, 200)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !f.recorder.bootstrapRefused.Load() {
		t.Fatal("empty transport200 hid acceptance of a changed absence selector")
	}
	fresh := runSignedCheckin(f.ctx, transport, message)
	var response struct {
		BootstrapToken []byte `plist:"BootstrapToken"`
	}
	if fresh.err != nil || fresh.status != 200 || plist.Unmarshal(fresh.body, &response) != nil || !bytes.Equal(response.BootstrapToken, plain) || f.recorder.bootstrapRefused.Load() {
		t.Fatal("new signed request failed to prepare/release the now-current bootstrap token")
	}
	clear(response.BootstrapToken)
	clear(fresh.body)
}

func TestOwnedPreparedSecretCancellationSuppressesOutput(t *testing.T) {
	for _, operation := range []string{"bootstrap", "RTS"} {
		for _, surface := range []string{"signed-http", "service-return"} {
			t.Run(operation+"/"+surface, func(t *testing.T) {
				f := newPolicyFixture(t)
				transport, cert, id := f.device(t, "cancel-secret")
				f.eligible(t, "cancel-secret")
				plan := f.plan(t, id, "cancel-secret", cert, true)
				before := f.snapshot(t, plan)
				var pid uint32
				if err := f.service.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
					t.Fatal(err)
				}
				holder, err := f.h.MigrationPool().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = holder.Rollback(f.ctx) }()
				if err = mdmboundary.LockDeviceChannel(f.ctx, holder, "cancel-secret"); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
				defer cancel()
				done := make(chan signedReply, 1)
				go func() {
					if surface == "signed-http" {
						message := map[string]any{"MessageType": "GetBootstrapToken", "UDID": "cancel-secret"}
						if operation == "RTS" {
							message = rtsRequest("cancel-secret")
						}
						done <- runSignedCheckin(ctx, transport, message)
						return
					}
					var body []byte
					var err error
					if operation == "bootstrap" {
						body, err = f.service.GetBootstrapTokenWithCertificate(ctx, cert, &mdm.GetBootstrapToken{Enrollment: mdm.Enrollment{UDID: "cancel-secret"}})
					} else {
						body, err = f.service.ReturnToServiceWithCertificate(ctx, cert, &ReturnToServiceRequest{UDID: "cancel-secret"})
					}
					done <- signedReply{body: body, err: err}
				}()
				// Preparation and its decryption transactions have completed/released; the
				// exact outer owner now retains the one connection and waits on channel.
				awaitOwnedPIDWait(f.ctx, t, f.h, pid, "pg_advisory_xact_lock", contenderReturned("signed request", done))
				cancel()
				select {
				case reply := <-done:
					defer clear(reply.body)
					if reply.err == nil || len(reply.body) != 0 {
						t.Fatalf("cancelled secret escaped %s: err=%v bytes=%d", surface, reply.err, len(reply.body))
					}
				case <-f.ctx.Done():
					t.Fatal(f.ctx.Err())
				}
				awaitOwnedRollback(f.ctx, t, f.h, pid)
				if !bytes.Equal(before, f.snapshot(t, plan)) {
					t.Fatal("cancelled prepared-secret owner changed plan/ciphertext/audit")
				}
			})
		}
	}
}
