package crypto_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestInstanceDEKManagerDerivesBlindIndexFromPersistedEnvelope(t *testing.T) {
	t.Parallel()
	harness := startCryptoSchema(t)
	ctx := context.Background()

	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	custody := staticTestCustody{
		current: brewcrypto.WrappingKey{Version: 7, Material: bytes.Repeat([]byte{0x71}, brewcrypto.KeyBytes)},
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(harness.ApplicationPool()), custody, rand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager() error = %v", err)
	}
	first, err := manager.EmailBlindIndex(ctx, []byte("owner@example.test"))
	if err != nil {
		t.Fatalf("EmailBlindIndex() error = %v", err)
	}
	second, err := manager.EmailBlindIndex(ctx, []byte("owner@example.test"))
	if err != nil {
		t.Fatalf("EmailBlindIndex() repeat error = %v", err)
	}
	if first != second {
		t.Fatal("EmailBlindIndex() changed after re-opening persisted custody")
	}

	var keyVersion, generation int32
	var ciphertext []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT wrapping_key_version, dek_generation, ciphertext FROM instance_dek_envelopes WHERE singleton`).Scan(&keyVersion, &generation, &ciphertext); err != nil {
		t.Fatalf("read persisted envelope: %v", err)
	}
	if keyVersion != 7 || generation != int32(brewcrypto.InitialDEKGeneration) || len(ciphertext) != brewcrypto.KeyBytes {
		t.Fatalf("persisted envelope = key %d generation %d ciphertext bytes %d", keyVersion, generation, len(ciphertext))
	}
}

func TestInstanceDEKManagerSealsEmailIdentityForItsExactRecord(t *testing.T) {
	t.Parallel()
	harness := startCryptoSchema(t)
	ctx := context.Background()

	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(harness.ApplicationPool()), staticTestCustody{
		current: brewcrypto.WrappingKey{Version: 3, Material: bytes.Repeat([]byte{0x31}, brewcrypto.KeyBytes)},
	}, rand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager() error = %v", err)
	}
	recordID := "123e4567-e89b-42d3-a456-426614174011"
	plaintext := []byte("owner@example.test")
	sealed, err := manager.SealEmailIdentity(ctx, recordID, plaintext)
	if err != nil {
		t.Fatalf("SealEmailIdentity() error = %v", err)
	}
	index, err := manager.EmailBlindIndex(ctx, plaintext)
	if err != nil {
		t.Fatalf("EmailBlindIndex() error = %v", err)
	}
	var userID string
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO users (role) VALUES ('owner') RETURNING id`).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO user_email_identities (
    id, user_id, blind_index_version, blind_index, nonce, ciphertext, tag
) VALUES ($1, $2, 1, $3, $4, $5, $6)`, recordID, userID, index[:], sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		t.Fatalf("persist sealed email identity: %v", err)
	}
	stored := brewcrypto.SealedEmailIdentity{}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT nonce, ciphertext, tag FROM user_email_identities WHERE id = $1`, recordID).Scan(&stored.Nonce, &stored.Ciphertext, &stored.Tag); err != nil {
		t.Fatalf("read sealed email identity: %v", err)
	}
	if bytes.Equal(stored.Ciphertext, plaintext) {
		t.Fatal("PostgreSQL persisted the plaintext email identity")
	}
	opened, err := manager.OpenEmailIdentity(ctx, recordID, stored)
	if err != nil {
		t.Fatalf("OpenEmailIdentity() error = %v", err)
	}
	defer clear(opened)
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("OpenEmailIdentity() = %q, want %q", opened, plaintext)
	}
	if _, err := manager.OpenEmailIdentity(ctx, "123e4567-e89b-42d3-a456-426614174012", sealed); err == nil {
		t.Fatal("OpenEmailIdentity() accepted ciphertext substituted onto another record")
	}
}

func TestConcurrentInstanceDEKRewrapConvergesOnOneRevision(t *testing.T) {
	t.Parallel()
	harness := startCryptoSchema(t)
	ctx := context.Background()

	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	store := brewcrypto.NewEnvelopeStore(harness.ApplicationPool())
	oldKey := brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x11}, brewcrypto.KeyBytes)}
	initial, err := brewcrypto.NewInstanceDEKManager(instanceID, store, staticTestCustody{current: oldKey}, rand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager(initial) error = %v", err)
	}
	if err := initial.Ready(ctx); err != nil {
		t.Fatalf("Ready(initial) error = %v", err)
	}
	recordID := "123e4567-e89b-42d3-a456-426614174021"
	sealed, err := initial.SealEmailIdentity(ctx, recordID, []byte("owner@example.test"))
	if err != nil {
		t.Fatalf("SealEmailIdentity() error = %v", err)
	}

	newKey := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x22}, brewcrypto.KeyBytes)}
	const workerCount = 8
	custody := &barrierTestCustody{current: newKey, old: oldKey, arrived: make(chan struct{}, workerCount), release: make(chan struct{})}
	managers := make([]*brewcrypto.InstanceDEKManager, 0, workerCount)
	for range workerCount {
		manager, managerErr := brewcrypto.NewInstanceDEKManager(instanceID, store, custody, rand.Reader)
		if managerErr != nil {
			t.Fatalf("NewInstanceDEKManager(rewrap) error = %v", managerErr)
		}
		managers = append(managers, manager)
	}
	errorsFromWorkers := make(chan error, workerCount)
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for _, manager := range managers {
		go func() {
			defer workers.Done()
			errorsFromWorkers <- manager.Rewrap(ctx)
		}()
	}
	for range workerCount {
		<-custody.arrived
	}
	close(custody.release)
	workers.Wait()
	close(errorsFromWorkers)
	for err := range errorsFromWorkers {
		if err != nil {
			t.Fatalf("concurrent Rewrap() error = %v", err)
		}
	}

	var revision int64
	var keyVersion int32
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT envelope_revision, wrapping_key_version FROM instance_dek_envelopes WHERE singleton`).Scan(&revision, &keyVersion); err != nil {
		t.Fatalf("read rewrapped envelope: %v", err)
	}
	if revision != 2 || keyVersion != 2 {
		t.Fatalf("rewrapped envelope = revision %d key version %d, want 2 and 2", revision, keyVersion)
	}
	opened, err := managers[0].OpenEmailIdentity(ctx, recordID, sealed)
	if err != nil {
		t.Fatalf("OpenEmailIdentity() after concurrent rewrap error = %v", err)
	}
	defer clear(opened)
	if string(opened) != "owner@example.test" {
		t.Fatalf("OpenEmailIdentity() after concurrent rewrap = %q", opened)
	}
}

func TestCompetingInstanceDEKRewrapNeverDowngradesNewerWinner(t *testing.T) {
	t.Parallel()
	harness := startCryptoSchema(t)
	ctx := context.Background()

	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	store := brewcrypto.NewEnvelopeStore(harness.ApplicationPool())
	first := brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x11}, brewcrypto.KeyBytes)}
	second := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x22}, brewcrypto.KeyBytes)}
	third := brewcrypto.WrappingKey{Version: 3, Material: bytes.Repeat([]byte{0x33}, brewcrypto.KeyBytes)}
	initial, err := brewcrypto.NewInstanceDEKManager(instanceID, store, staticTestCustody{current: first}, rand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager(initial) error = %v", err)
	}
	if err := initial.Ready(ctx); err != nil {
		t.Fatalf("Ready(initial) error = %v", err)
	}

	lowCustody := &blockingOldKeyCustody{
		current: second,
		keys:    map[uint32]brewcrypto.WrappingKey{1: first, 2: second, 3: third},
		arrived: make(chan struct{}), release: make(chan struct{}),
	}
	low, err := brewcrypto.NewInstanceDEKManager(instanceID, store, lowCustody, rand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager(low) error = %v", err)
	}
	high, err := brewcrypto.NewInstanceDEKManager(instanceID, store, staticTestCustody{
		current: third,
		old:     map[uint32]brewcrypto.WrappingKey{1: first, 2: second},
	}, rand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager(high) error = %v", err)
	}

	lowResult := make(chan error, 1)
	go func() { lowResult <- low.Rewrap(ctx) }()
	<-lowCustody.arrived
	if err := high.Rewrap(ctx); err != nil {
		t.Fatalf("high Rewrap() error = %v", err)
	}
	close(lowCustody.release)
	if err := <-lowResult; err == nil {
		t.Fatal("lower-target Rewrap() succeeded after a newer key version committed")
	}

	var revision int64
	var keyVersion int32
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT envelope_revision, wrapping_key_version FROM instance_dek_envelopes WHERE singleton`).Scan(&revision, &keyVersion); err != nil {
		t.Fatalf("read final envelope: %v", err)
	}
	if revision != 2 || keyVersion != 3 {
		t.Fatalf("final envelope = revision %d key version %d, want 2 and 3", revision, keyVersion)
	}
}

func TestInstanceDEKStartupConvergesOldEnvelopeToCurrentCustody(t *testing.T) {
	t.Parallel()
	harness := startCryptoSchema(t)
	ctx := context.Background()

	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	store := brewcrypto.NewEnvelopeStore(harness.ApplicationPool())
	oldKey := brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x41}, brewcrypto.KeyBytes)}
	initial, err := brewcrypto.NewInstanceDEKManager(instanceID, store, staticTestCustody{current: oldKey}, rand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager(initial) error = %v", err)
	}
	if err := initial.Ready(ctx); err != nil {
		t.Fatalf("Ready(initial) error = %v", err)
	}
	recordID := "123e4567-e89b-42d3-a456-426614174031"
	sealed, err := initial.SealEmailIdentity(ctx, recordID, []byte("owner@example.test"))
	if err != nil {
		t.Fatalf("SealEmailIdentity() error = %v", err)
	}

	newKey := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)}
	rotating, err := brewcrypto.NewInstanceDEKManager(instanceID, store, staticTestCustody{
		current: newKey,
		old:     map[uint32]brewcrypto.WrappingKey{1: oldKey},
	}, rand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager(rotating) error = %v", err)
	}
	preparer, ok := any(rotating).(interface{ Prepare(context.Context) error })
	if !ok {
		t.Fatal("InstanceDEKManager does not expose a startup preparation lifecycle")
	}
	if err := preparer.Prepare(ctx); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	var keyVersion int32
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT wrapping_key_version FROM instance_dek_envelopes WHERE singleton`).Scan(&keyVersion); err != nil {
		t.Fatalf("read prepared envelope: %v", err)
	}
	if keyVersion != 2 {
		t.Fatalf("prepared wrapping key version = %d, want 2", keyVersion)
	}
	opened, err := rotating.OpenEmailIdentity(ctx, recordID, sealed)
	if err != nil {
		t.Fatalf("OpenEmailIdentity() after Prepare error = %v", err)
	}
	defer clear(opened)
	if string(opened) != "owner@example.test" {
		t.Fatalf("OpenEmailIdentity() after Prepare = %q", opened)
	}
}

type staticTestCustody struct {
	current brewcrypto.WrappingKey
	old     map[uint32]brewcrypto.WrappingKey
}

type barrierTestCustody struct {
	current brewcrypto.WrappingKey
	old     brewcrypto.WrappingKey
	arrived chan struct{}
	release chan struct{}
}

type blockingOldKeyCustody struct {
	current brewcrypto.WrappingKey
	keys    map[uint32]brewcrypto.WrappingKey
	arrived chan struct{}
	release chan struct{}
}

func (custody *blockingOldKeyCustody) CurrentWrappingKey() (brewcrypto.WrappingKey, error) {
	return custody.current, nil
}

func (custody *blockingOldKeyCustody) WrappingKey(version uint32) (brewcrypto.WrappingKey, error) {
	key, ok := custody.keys[version]
	if !ok {
		return brewcrypto.WrappingKey{}, errors.New("test wrapping key unavailable")
	}
	if version == 1 {
		close(custody.arrived)
		<-custody.release
	}
	return key, nil
}

func (custody *barrierTestCustody) CurrentWrappingKey() (brewcrypto.WrappingKey, error) {
	return custody.current, nil
}

func (custody *barrierTestCustody) WrappingKey(version uint32) (brewcrypto.WrappingKey, error) {
	if version == custody.current.Version {
		return custody.current, nil
	}
	if version != custody.old.Version {
		return brewcrypto.WrappingKey{}, errors.New("test wrapping key unavailable")
	}
	custody.arrived <- struct{}{}
	<-custody.release
	return custody.old, nil
}

func (custody staticTestCustody) CurrentWrappingKey() (brewcrypto.WrappingKey, error) {
	return custody.current, nil
}

func (custody staticTestCustody) WrappingKey(version uint32) (brewcrypto.WrappingKey, error) {
	if version == custody.current.Version {
		return custody.current, nil
	}
	if key, ok := custody.old[version]; ok {
		return key, nil
	}
	return brewcrypto.WrappingKey{}, errors.New("test wrapping key unavailable")
}

func TestEnvelopeRewrapUsesLockedCompareAndSwapWithoutPlaintext(t *testing.T) {
	t.Parallel()
	harness := startCryptoSchema(t)
	ctx := context.Background()

	var instanceText string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceText); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	instance, err := brewcrypto.ParseInstanceIdentity(instanceText)
	if err != nil {
		t.Fatalf("ParseInstanceIdentity() error = %v", err)
	}
	record, err := brewcrypto.ParseRecordIdentity(instanceText)
	if err != nil {
		t.Fatalf("ParseRecordIdentity() error = %v", err)
	}
	plaintext := bytes.Repeat([]byte{9}, brewcrypto.KeyBytes)
	first, err := brewcrypto.SealDEK(rand.Reader, bytes.Repeat([]byte{1}, brewcrypto.KeyBytes), instance, record, brewcrypto.InitialDEKGeneration, 1, plaintext)
	if err != nil {
		t.Fatalf("SealDEK(first) error = %v", err)
	}
	store := brewcrypto.NewEnvelopeStore(harness.ApplicationPool())
	if err := store.Initialize(ctx, instanceText, first); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	second, err := brewcrypto.SealDEK(rand.Reader, bytes.Repeat([]byte{2}, brewcrypto.KeyBytes), instance, record, brewcrypto.InitialDEKGeneration, 2, plaintext)
	if err != nil {
		t.Fatalf("SealDEK(second) error = %v", err)
	}
	var stale brewcrypto.StoredEnvelope
	if err := store.WithTx(ctx, func(tx pgx.Tx) error {
		var readErr error
		stale, readErr = store.ReadForRewrap(ctx, tx)
		return readErr
	}); err != nil {
		t.Fatalf("ReadForRewrap() error = %v", err)
	}
	if got := stale.Envelope.DEKGeneration(); got != brewcrypto.InitialDEKGeneration {
		t.Fatalf("ReadForRewrap() DEK generation = %d, want %d", got, brewcrypto.InitialDEKGeneration)
	}
	if err := store.WithTx(ctx, func(tx pgx.Tx) error {
		return store.CommitRewrap(ctx, tx, stale, second)
	}); err != nil {
		t.Fatalf("CommitRewrap() error = %v", err)
	}
	if err := store.WithTx(ctx, func(tx pgx.Tx) error {
		return store.CommitRewrap(ctx, tx, stale, first)
	}); !errors.Is(err, brewcrypto.ErrEnvelopeCAS) {
		t.Fatalf("stale CommitRewrap() error = %v, want CAS error", err)
	}
	var current brewcrypto.StoredEnvelope
	if err := store.WithTx(ctx, func(tx pgx.Tx) error {
		var readErr error
		current, readErr = store.ReadForRewrap(ctx, tx)
		return readErr
	}); err != nil {
		t.Fatalf("ReadForRewrap() after rewrap error = %v", err)
	}
	if got := current.Envelope.DEKGeneration(); got != brewcrypto.InitialDEKGeneration {
		t.Fatalf("rewrap DEK generation = %d, want %d", got, brewcrypto.InitialDEKGeneration)
	}
}

func startCryptoSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	return testdb.StartWithSchema(t, cryptoSchemaSource(t))
}

func cryptoSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql"} {
		// #nosec G304 -- name is selected only from the static test-owned list above.
		content, err := os.ReadFile("../../db/schema/" + name)
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return source
}
