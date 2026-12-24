package main

import (
	"crypto/rand"
	"maps"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestPreAnchorRestoreRecordsAuthenticatedWrappingKey(t *testing.T) {
	const currentSetting = "BREWMDM_DEK_WRAPPING_KEY"
	const previousSetting = "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"
	const previousVersionSetting = "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION"
	ctx := t.Context()
	values := servingEnvironment("https://issuer.example.test")
	values[currentSetting] = recoveryFixtureKey(0x67)
	values["BREWMDM_DEK_WRAPPING_KEY_VERSION"] = "2"
	values[previousSetting] = recoveryFixtureKey(0x31)
	values[previousVersionSetting] = "1"
	load := func(t *testing.T, values map[string]string) config.Config {
		t.Helper()
		process, err := config.LoadOperational(environmentLookup(values))
		if err != nil {
			t.Fatal(err)
		}
		return process
	}
	process := load(t, values)
	version, material, ok := process.PreviousDEKWrappingKey()
	if !ok {
		t.Fatal("fixture previous wrapping key is missing")
	}
	defer clear(material)
	previous := brewcrypto.WrappingKey{Version: version, Material: material}
	previousCustody, err := brewcrypto.NewStaticKeyCustody(previous)
	if err != nil {
		t.Fatal(err)
	}
	predecessor := startRecoveryPredecessor(t)
	instance := oidcOnlyInstance(ctx, t, predecessor)
	manager, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(predecessor.ApplicationPool()), previousCustody, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Ready(ctx); err != nil {
		t.Fatalf("seed the pre-anchor envelope: %v", err)
	}

	restored := predecessor.RestoredCopy(t)
	pool := restored.ApplicationPool()
	useRecoveryFixtureDatabase(t, restored)
	process.MigrationDatabaseURL = os.Getenv("BREWMDM_MIGRATION_DATABASE_URL")
	var mailQuota config.MailQuotaKey
	if err := prepareSchemaWithAssetKeys(ctx, process, mailQuota, nil); err != nil {
		t.Fatalf("upgrade the restored database: %v", err)
	}
	store := brewcrypto.NewEnvelopeStore(pool)
	original, err := store.Read(ctx)
	if err != nil || original.Envelope.WrappingKeyVersion != 1 {
		t.Fatalf("restored envelope must still use version 1: %v", err)
	}
	assertVersions := func(t *testing.T, want ...int32) {
		t.Helper()
		var got []int32
		err := pool.QueryRow(t.Context(), `SELECT ARRAY(SELECT key_version FROM public.instance_key_checks
 WHERE domain = 'data-encryption' ORDER BY key_version)`).Scan(&got)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("data-encryption checks = %v, want %v (%v)", got, want, err)
		}
	}
	t.Run("wrong previous key cannot anchor the restore", func(t *testing.T) {
		wrong := maps.Clone(values)
		wrong[previousSetting] = recoveryFixtureKey(0x44)
		err := preflightInstanceKeys(t.Context(), pool, load(t, wrong), mailQuota, true)
		assertRecoveryWrongKey(t, err, currentSetting) // Stored envelope refusal names the wrapping key domain.
		var count int
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM public.instance_key_checks`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("invalid envelope key wrote a check or count failed: %d (%v)", count, err)
		}
	})
	if err := preflightInstanceKeys(ctx, pool, process, mailQuota, false); err != nil {
		t.Fatalf("read-only restore preflight: %v", err)
	}
	assertVersions(t)
	for _, pass := range []string{"first", "second"} {
		if err := preflightInstanceKeys(ctx, pool, process, mailQuota, true); err != nil {
			t.Fatalf("%s writing preflight with the same keys: %v", pass, err)
		}
		assertVersions(t, 1)
	}
	unrotated, err := store.Read(ctx)
	if err != nil || !reflect.DeepEqual(unrotated, original) {
		t.Fatalf("preflight changed the restored envelope or could not read it: %v", err)
	}

	current := brewcrypto.WrappingKey{Version: process.DEKWrappingKeyVersion, Material: process.DEKWrappingKey()}
	defer clear(current.Material)
	rotationCustody, err := brewcrypto.NewStaticKeyCustody(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	manager, err = brewcrypto.NewInstanceDEKManager(instance.String(), store, rotationCustody, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(ctx); err != nil {
		t.Fatalf("rewrap the restored envelope: %v", err)
	}
	t.Run("previous check still refuses mismatched material after rewrap", func(t *testing.T) {
		wrong := maps.Clone(values)
		wrong[previousSetting] = recoveryFixtureKey(0x44)
		err := preflightInstanceKeys(t.Context(), pool, load(t, wrong), mailQuota, true)
		assertRecoveryWrongKey(t, err, previousSetting)
		assertVersions(t, 1)
	})
	// Retirement of the previous key need not wait for another start with both
	// keys. The rewrapped envelope is now evidence for the new current key.
	delete(values, previousSetting)
	delete(values, previousVersionSetting)
	if err := preflightInstanceKeys(ctx, pool, load(t, values), mailQuota, true); err != nil {
		t.Fatalf("preflight after rewrap with only the current key: %v", err)
	}
	assertVersions(t, 1, 2)
}
