package endpointlogstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestPostgresRepositoryDeviceAdmission(t *testing.T) {
	t.Parallel()
	h := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	pool := h.ApplicationPool()
	owner := seedEndpointLogOwner(ctx, t, h, authz.Owner)
	repo := NewPostgresRepository(pool)
	service := New(repo, P1363Verifier{}, repo)
	now := time.Now().UTC().Truncate(time.Microsecond)
	service.now = func() time.Time { return now }
	_, err := pool.Exec(ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
		SELECT 'endpointLogStream.' || name, to_jsonb(amount), 1, $1, $2, clock_timestamp()
		FROM (VALUES ('perDeviceStorageMiB',1), ('perInstanceStorageMiB',2),
		('perDeviceRefusedReceipts',1), ('perInstanceRefusedReceipts',3)) AS settings(name,amount)`, owner.UserID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	type device struct {
		id    string
		token []byte
		key   *ecdsa.PrivateKey
	}
	newDevice := func() device {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token, id := seedEndpointLogDevice(ctx, t, h, key)
		if err := service.Configure(ctx, owner, Configuration{DeviceID: id, State: "enabled", RetentionClass: "diagnostic", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return device{id, token, key}
	}
	sign := func(d device) []byte { return signedEndpointLogBatchWithID(t, d.key, uuid.NewString()) }
	send := func(d device, raw []byte, want string) Receipt {
		t.Helper()
		got, replay, err := service.Accept(ctx, d.token, raw)
		if err != nil {
			t.Fatal(err)
		}
		if got.Disposition != want || replay != (want == "replayed") || got.StreamReceiptID == "" {
			t.Fatalf("disposition = %s, want %s; replay=%t receipt=%q", got.Disposition, want, replay, got.StreamReceiptID)
		}
		return got
	}
	// Complete a MiB of retained payload after one signed batch.
	fill := func(d device, raw []byte) {
		t.Helper()
		_, err := pool.Exec(ctx, `INSERT INTO endpoint_log_stream_batches(
			id,instance_id,device_id,batch_id,first_sequence,last_sequence,record_count,payload,
			batch_sha256,payload_sha256,loss_ledger_sha256,signature,retention_class,received_at,receipt_id)
			SELECT gen_random_uuid(),instance_id,device_id,gen_random_uuid(),2,2,1,$2,
			batch_sha256,payload_sha256,loss_ledger_sha256,signature,retention_class,received_at,gen_random_uuid()
			FROM endpoint_log_stream_batches WHERE device_id=$1`, d.id, make([]byte, (1<<20)-len(raw)))
		if err != nil {
			t.Fatal(err)
		}
	}
	a, b, c, d := newDevice(), newDevice(), newDevice(), newDevice()
	raw := sign(a)
	accepted := send(a, raw, "accepted")
	fill(a, raw)
	declined := sign(a)
	refused := send(a, declined, "refused")
	if _, _, err := service.Accept(ctx, a.token, sign(a)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("additional receipt: %v", err)
	}
	other := sign(b)
	send(b, other, "accepted")
	fill(b, other)
	send(b, sign(b), "refused")
	send(c, sign(c), "refused")
	if _, _, err := service.Accept(ctx, d.token, sign(d)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("instance receipt limit: %v", err)
	}
	if got := send(a, raw, "replayed"); got.StreamReceiptID != accepted.StreamReceiptID || !got.ReceivedAt.Equal(accepted.ReceivedAt) {
		t.Fatal("accepted receipt changed")
	}
	if got := send(a, declined, "refused"); got.StreamReceiptID != refused.StreamReceiptID || !got.ReceivedAt.Equal(refused.ReceivedAt) {
		t.Fatal("refused receipt changed")
	}
}
