package onboarding

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPostgresOnboardingRetryAndTopicTransition(t *testing.T) {
	ctx := context.Background()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000182_mdm_credentials.sql"} {
		data, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	pool := harness.ApplicationPool()
	pending := Pending{ID: uuid.New(), IdempotencyDigest: sha256.Sum256([]byte("retry-id")), Key: Coordinate{Reference: "test/key", VersionLocator: "v1"}, CSRDER: []byte("public csr"), CreatedAt: time.Now().UTC()}
	pending.CSRDigest = sha256.Sum256(pending.CSRDER)
	transact := func(operation func(*PostgresRepository) error) error {
		return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			repository, err := NewPostgresRepository(tx)
			if err != nil {
				return err
			}
			return operation(repository)
		})
	}
	for range 2 {
		if err := transact(func(repository *PostgresRepository) error { _, err := repository.Start(ctx, pending); return err }); err != nil {
			t.Fatalf("application-role retry: %v", err)
		}
	}
	facts := CertificateFacts{Topic: "com.apple.mgmt.first", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	calls := 0
	persist := func(context.Context) (Coordinate, error) {
		calls++
		return Coordinate{Reference: "test/cert", VersionLocator: "v2"}, nil
	}
	// A restored fleet can have an enrolment topic before its selector is
	// installed. First setup must not replace that identity either.
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES ('synthetic-existing-channel')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
VALUES ($1,'synthetic-existing-channel','synthetic-existing-channel','device',$2,'fixture','00',true,1)`, uuid.New(), facts.Topic); err != nil {
		t.Fatal(err)
	}
	wrongFirstTopic := facts
	wrongFirstTopic.Topic = "com.apple.mgmt.unrelated"
	if err := transact(func(repository *PostgresRepository) error {
		return repository.Complete(ctx, pending.ID, wrongFirstTopic, "account", persist)
	}); !errors.Is(err, ErrTopicChanged) || calls != 0 {
		t.Fatalf("restored fleet allowed a different first topic: %v, writes=%d", err, calls)
	}
	failure := errors.New("custody unavailable")
	if err := transact(func(repository *PostgresRepository) error {
		return repository.Complete(ctx, pending.ID, facts, "account", func(context.Context) (Coordinate, error) { return Coordinate{}, failure })
	}); !errors.Is(err, failure) {
		t.Fatalf("custody failure: %v", err)
	}
	if err := transact(func(repository *PostgresRepository) error { _, err := repository.Lookup(ctx, pending.ID); return err }); err != nil {
		t.Fatalf("pending lost on failure: %v", err)
	}
	if err := transact(func(repository *PostgresRepository) error {
		return repository.Complete(ctx, pending.ID, facts, "account", persist)
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("store calls=%d", calls)
	}
	pending.ID = uuid.New()
	pending.IdempotencyDigest = sha256.Sum256([]byte("renewal"))
	if err := transact(func(repository *PostgresRepository) error { _, err := repository.Start(ctx, pending); return err }); err != nil {
		t.Fatal(err)
	}
	changed := facts
	changed.Topic = "com.apple.mgmt.replacement"
	if err := transact(func(repository *PostgresRepository) error {
		return repository.Complete(ctx, pending.ID, changed, "account", persist)
	}); !errors.Is(err, ErrTopicChanged) {
		t.Fatalf("topic change: %v", err)
	}
	if calls != 1 {
		t.Fatal("topic conflict wrote custody")
	}
	var topic string
	if err := pool.QueryRow(ctx, "SELECT push_topic FROM mdm_instance_credentials WHERE credential_kind='push-certificate'").Scan(&topic); err != nil || topic != facts.Topic {
		t.Fatalf("retained topic %q: %v", topic, err)
	}
	if err := transact(func(repository *PostgresRepository) error {
		return repository.Complete(ctx, pending.ID, facts, "account", persist)
	}); err != nil {
		t.Fatalf("same topic renewal: %v", err)
	}
	if err := transact(func(repository *PostgresRepository) error {
		return repository.Complete(ctx, pending.ID, facts, "account", persist)
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("completed session replay: %v", err)
	}
	if calls != 2 {
		t.Fatalf("store calls=%d", calls)
	}
}
