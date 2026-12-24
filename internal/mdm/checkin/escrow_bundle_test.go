package checkin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	nanomdm "github.com/micromdm/nanomdm/mdm"
)

func TestEscrowPreparationRTSFailureClearsPartialOutput(t *testing.T) {
	t.Parallel()
	f := newEscrowFixture(t)
	id := f.enrol(t)
	f.storeBootstrap(t, []byte("synthetic-partial-output"))
	plan := f.plan(t, id, []byte("synthetic-wifi"), true)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_wifi SET tag=decode(repeat('00',16),'hex') WHERE plan_id=$1`, plan); err != nil {
		t.Fatal(err)
	}
	request := &ReturnToServiceRequest{UDID: f.channel}
	out := &preparedRTS{request: request}
	e := nanomdm.Enrollment{UDID: f.channel}
	// Use the actual private preparation implementation and its error boundary.
	// Bootstrap opens first; the later Wi-Fi authentication must refuse without
	// retaining that already-opened operation-local secret in the failed object.
	err := f.p.prepare(f.ctx, f.cert.Raw, &e, request, escrowRTS, nil, &out.preparedEscrow)
	if err == nil || !out.material.closed.Load() || out.material.bootstrap != nil || out.material.wifi != nil {
		t.Fatal("failed RTS preparation retained partial plaintext")
	}
	if err = compareRTSLocked(f.ctx, nil, out); err == nil {
		t.Fatal("failed preparation became a comparison grant")
	}
}

func TestEscrowPreparationStaleEnvelopeDuringResourceEntry(t *testing.T) {
	t.Parallel()
	f := newEscrowFixture(t)
	// Hold the envelope update so the released short-read transaction can observe
	// the old E, then wait at the real resource-entry FOR SHARE. The committed
	// revision change must refuse rather than authenticating under a new E.
	hold, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	escrowExec(f.ctx, t, hold, `UPDATE instance_dek_envelopes SET envelope_revision=envelope_revision+1 WHERE singleton`)
	var pid uint32
	// A bounded dedicated connection is not retained: it merely identifies the
	// sole preparation-pool backend used by both subsequent transactions.
	conn, err := f.pool.Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	pid = conn.Conn().PgConn().PID()
	conn.Release()
	result := make(chan error, 1)
	ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
	defer cancel()
	go func() {
		p, e := f.p.prepareTokenUpdate(ctx, f.cert.Raw, f.update())
		if p != nil {
			p.close()
		}
		result <- e
	}()
	awaitEscrowLock(t, f, pid, contenderReturned("preparation", result))
	if err = hold.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-result:
		requireEscrowStale(t, err)
	case <-ctx.Done():
		t.Fatal("resource-entry wait did not resume")
	}
	if f.pool.Stat().AcquiredConns() != 0 {
		t.Fatal("failed preparation retained read/resource transaction")
	}
}

func TestEscrowPreparationFixedKindAndMalformedCiphertext(t *testing.T) {
	t.Parallel()
	f := newEscrowFixture(t)
	f.storeBootstrap(t, []byte("synthetic-kind-control"))
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_device_escrow SET id=$1 WHERE device_channel_id=$2 AND token_kind='bootstrap'`, escrowRecordID("unlock", f.channel), f.channel); err != nil {
		t.Fatal(err)
	}
	get := &nanomdm.GetBootstrapToken{Enrollment: nanomdm.Enrollment{UDID: f.channel}}
	if p, err := f.p.prepareGetBootstrap(f.ctx, f.cert.Raw, get); err == nil || p != nil {
		t.Fatal("bootstrap adopted wrong-kind row identity")
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_device_escrow SET id=$1,tag=decode(repeat('00',16),'hex') WHERE device_channel_id=$2 AND token_kind='bootstrap'`, escrowRecordID("bootstrap", f.channel), f.channel); err != nil {
		t.Fatal(err)
	}
	if p, err := f.p.prepareGetBootstrap(f.ctx, f.cert.Raw, get); err == nil || p != nil {
		t.Fatal("malformed authenticated ciphertext accepted")
	}
	// A changed persisted UUID is not silently repaired even on a write path.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,'unlock',1,1,decode(repeat('00',12),'hex'),'x',decode(repeat('00',16),'hex'))`, uuid.New(), f.channel); err != nil {
		t.Fatal(err)
	}
	if p, err := f.p.prepareTokenUpdate(f.ctx, f.cert.Raw, f.update()); !errors.Is(err, mdmboundary.ErrEscrowUnavailable) || p != nil {
		t.Fatal("write path adopted or repaired wrong stable unlock identity", err)
	}
}
