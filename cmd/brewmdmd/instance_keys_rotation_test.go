package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestSequentialDEKRotationsWithoutIntermediateCheck(t *testing.T) {
	t.Parallel()
	const currentSetting = "BREWMDM_DEK_WRAPPING_KEY"
	const previousSetting = "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	instance := oidcOnlyInstance(ctx, t, h)
	store := brewcrypto.NewEnvelopeStore(pool)
	newKey := func(version uint32) brewcrypto.WrappingKey {
		material := make([]byte, brewcrypto.KeyBytes)
		if _, err := rand.Read(material); err != nil {
			t.Fatal("generate synthetic wrapping key")
		}
		t.Cleanup(func() { clear(material) })
		return brewcrypto.WrappingKey{Version: version, Material: material}
	}
	v1, v2, v3 := newKey(1), newKey(2), newKey(3)
	noPrevious := brewcrypto.WrappingKey{}
	load := func(current, previous brewcrypto.WrappingKey) config.Config {
		t.Helper()
		values := servingEnvironment("https://issuer.example.test")
		values[currentSetting] = base64.RawURLEncoding.EncodeToString(current.Material)
		values[currentSetting+"_VERSION"] = strconv.FormatUint(uint64(current.Version), 10)
		if previous.Version != 0 {
			values[previousSetting] = base64.RawURLEncoding.EncodeToString(previous.Material)
			values[previousSetting+"_VERSION"] = strconv.FormatUint(uint64(previous.Version), 10)
		}
		process, err := config.LoadOperational(environmentLookup(values))
		if err != nil {
			t.Fatalf("load synthetic wrapping configuration: %v", err)
		}
		return process
	}
	preflight := func(process config.Config, record bool) error {
		return preflightInstanceKeys(ctx, pool, process, config.MailQuotaKey{}, record)
	}
	prepare := func(current brewcrypto.WrappingKey, history ...brewcrypto.WrappingKey) brewcrypto.StoredEnvelope {
		t.Helper()
		custody, err := brewcrypto.NewStaticKeyCustody(current, history...)
		if err != nil {
			t.Fatal(err)
		}
		manager, err := brewcrypto.NewInstanceDEKManager(instance.String(), store, custody, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := manager.Prepare(ctx); err != nil {
			t.Fatalf("prepare envelope under version %d: %v", current.Version, err)
		}
		envelope, err := store.Read(ctx)
		if err != nil || envelope.Envelope.WrappingKeyVersion != current.Version {
			t.Fatalf("envelope wrapping version = %d, want %d (%v)", envelope.Envelope.WrappingKeyVersion, current.Version, err)
		}
		return envelope
	}
	checks := func(want ...int32) [][]byte {
		t.Helper()
		var versions []int32
		var values [][]byte
		err := pool.QueryRow(ctx, `SELECT array_agg(key_version ORDER BY key_version), array_agg(check_value ORDER BY key_version)
 FROM public.instance_key_checks WHERE domain = 'data-encryption'`).Scan(&versions, &values)
		if err != nil || !slices.Equal(versions, want) || len(values) != len(want) {
			t.Fatalf("data-encryption check versions = %v, want %v (%v)", versions, want, err)
		}
		return values
	}
	unchangedEnvelope := func(want brewcrypto.StoredEnvelope) {
		t.Helper()
		got, err := store.Read(ctx)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("preflight changed the envelope or could not read it: %v", err)
		}
	}

	initialStartup := load(v1, noPrevious)
	if err := preflight(initialStartup, false); err != nil {
		t.Fatalf("read-only preflight for initial startup: %v", err)
	}
	if err := preflight(initialStartup, true); err != nil {
		t.Fatalf("record the initial wrapping key: %v", err)
	}
	initialChecks := checks(1)
	initial := prepare(v1)
	firstRotation := load(v2, v1)
	if err := preflight(firstRotation, false); err != nil {
		t.Fatalf("read-only preflight for the first rotation: %v", err)
	}
	if err := preflight(firstRotation, true); err != nil {
		t.Fatalf("recording preflight for the first rotation: %v", err)
	}
	atV2 := prepare(v2, v1)
	if !reflect.DeepEqual(checks(1), initialChecks) {
		t.Fatal("first rewrap changed the historical check")
	}

	// The first startup finished its rewrap but never preflighted again with
	// version 2 as current. The next startup supplies only versions 3 and 2.
	wrongV2 := newKey(2)
	for _, previous := range []brewcrypto.WrappingKey{noPrevious, wrongV2} {
		err := preflight(load(v3, previous), true)
		assertRecoveryWrongKey(t, err, currentSetting)
		if !errors.Is(err, brewcrypto.ErrInstanceEnvelopeKey) {
			t.Fatal("missing or wrong historical material was not refused by envelope verification")
		}
	}
	unchangedEnvelope(atV2)
	if !reflect.DeepEqual(checks(1), initialChecks) {
		t.Fatal("refused preflight changed the historical check")
	}
	secondRotation := load(v3, v2)
	if err := preflight(secondRotation, false); err != nil {
		t.Fatalf("read-only preflight refused a valid second rotation with an unchecked opener: %v", err)
	}
	unchangedEnvelope(atV2)
	if !reflect.DeepEqual(checks(1), initialChecks) {
		t.Fatal("read-only preflight changed the historical check")
	}
	if err := preflight(secondRotation, true); err != nil {
		t.Fatalf("recording preflight for the second rotation: %v", err)
	}
	unchangedEnvelope(atV2)
	secondChecks := checks(1, 2)
	if !reflect.DeepEqual(secondChecks[:1], initialChecks) {
		t.Fatal("recording the envelope opener changed the historical check")
	}

	atV3 := prepare(v3, v2)
	if atV2.Envelope.DEKGeneration() != initial.Envelope.DEKGeneration() || atV3.Envelope.DEKGeneration() != initial.Envelope.DEKGeneration() {
		t.Fatal("rewrapping changed the instance DEK generation")
	}
	// The version 2 check must match the actual opener. With the envelope
	// now at version 3, this comparison no longer depends on opening with 2.
	if err := preflight(secondRotation, false); err != nil {
		t.Fatalf("read-only preflight with the recorded historical key: %v", err)
	}
	err := preflight(load(v3, wrongV2), true)
	assertRecoveryWrongKey(t, err, previousSetting)
	if !errors.Is(err, errUnverifiedInstanceKey) {
		t.Fatal("wrong historical material was not refused by the recorded check")
	}
	unchangedEnvelope(atV3)
	if !reflect.DeepEqual(checks(1, 2), secondChecks) {
		t.Fatal("second rewrap or refused preflight changed the recorded checks")
	}
	if err := preflight(load(v3, noPrevious), true); err != nil {
		t.Fatalf("record version 3 after it can open the envelope: %v", err)
	}
	unchangedEnvelope(atV3)
	if !reflect.DeepEqual(checks(1, 2, 3)[:2], secondChecks) {
		t.Fatal("recording version 3 changed an earlier check")
	}
}
