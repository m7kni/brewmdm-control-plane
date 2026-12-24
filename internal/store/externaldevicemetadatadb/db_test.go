package externaldevicemetadatadb

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
)

type nonTransactionalDB struct{ execCalls int }

func (db *nonTransactionalDB) Exec(context.Context, string, ...interface{}) (pgconn.CommandTag, error) {
	db.execCalls++
	return pgconn.CommandTag{}, nil
}

func (*nonTransactionalDB) Query(context.Context, string, ...interface{}) (pgx.Rows, error) {
	return nil, nil
}

func (*nonTransactionalDB) QueryRow(context.Context, string, ...interface{}) pgx.Row {
	return nil
}

func TestPublishSnapshotRefusesNonTransactionalDatabase(t *testing.T) {
	db := &nonTransactionalDB{}
	err := New(db).PublishSnapshot(context.Background(), externaldevicemetadata.Snapshot{
		ProviderConfigurationID: uuid.New(),
		ProviderKind:            externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
		ID:                      uuid.New(),
		SyncRunID:               uuid.New(),
		RetrievedAt:             time.Now().UTC(),
		SourceDigest:            bytes.Repeat([]byte{0x42}, 32),
		Records:                 []externaldevicemetadata.ExternalDeviceRecord{},
		Correlations:            []externaldevicemetadata.CorrelationResult{},
	})
	if err == nil {
		t.Fatal("PublishSnapshot() succeeded without transaction support")
	}
	if db.execCalls != 0 {
		t.Fatalf("PublishSnapshot() executed %d writes before refusing transactionless database", db.execCalls)
	}
}

type inventoryErrorProvider struct{ err error }

func (inventoryErrorProvider) Kind() string {
	return externaldevicemetadata.ProviderKindMicrosoftIntuneGraph
}

func (provider inventoryErrorProvider) Inventory(context.Context, uuid.UUID, uuid.UUID, time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error) {
	return nil, provider.err
}

type failureRecordingDB struct {
	err        error
	contextErr error
}

func (db *failureRecordingDB) Exec(ctx context.Context, _ string, _ ...interface{}) (pgconn.CommandTag, error) {
	db.contextErr = ctx.Err()
	return pgconn.CommandTag{}, db.err
}

func (*failureRecordingDB) Query(context.Context, string, ...interface{}) (pgx.Rows, error) {
	return nil, nil
}

func (*failureRecordingDB) QueryRow(context.Context, string, ...interface{}) pgx.Row { return nil }

func TestSyncPreservesOriginalFailureWhenFailureReceiptWriteAlsoFails(t *testing.T) {
	cause := errors.New("inventory failed")
	writeErr := errors.New("failure receipt failed")
	db := &failureRecordingDB{err: writeErr}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := New(db).Sync(ctx, inventoryErrorProvider{err: cause}, uuid.New(), uuid.New(), uuid.New(), time.Now().UTC())
	if !errors.Is(err, cause) || !errors.Is(err, writeErr) {
		t.Fatalf("Sync() error = %v, want original and receipt failures", err)
	}
	if db.contextErr != nil {
		t.Fatalf("failure receipt inherited canceled context: %v", db.contextErr)
	}
}
