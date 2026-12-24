package crypto_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// A wrapping-key rotation rolls across two nodes one at a time. The first
// node to hold the new key leaves the envelope alone while the other still
// runs on the old key only, and the rewrap happens once both hold it. Every
// seal and open succeeds on both nodes at every step.
func TestInstanceDEKRewrapWaitsUntilEveryNodeHoldsTheNewKey(t *testing.T) {
	t.Parallel()
	harness := startCryptoSchema(t)
	ctx := context.Background()

	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	store := brewcrypto.NewEnvelopeStore(harness.ApplicationPool())
	oldKey := brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x11}, brewcrypto.KeyBytes)}
	newKey := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x22}, brewcrypto.KeyBytes)}
	onOldKey := staticTestCustody{current: oldKey}
	onNewKey := staticTestCustody{current: newKey, old: map[uint32]brewcrypto.WrappingKey{oldKey.Version: oldKey}}
	start := func(custody staticTestCustody) *brewcrypto.InstanceDEKManager {
		t.Helper()
		manager, err := brewcrypto.NewInstanceDEKManager(instanceID, store, custody, rand.Reader)
		if err != nil {
			t.Fatalf("NewInstanceDEKManager() error = %v", err)
		}
		return manager
	}

	// held is each live node's wrapping-key versions, as a node registry
	// would list them; the gate allows a rewrap once every node lists the target.
	held := map[string][]uint32{}
	var asked [][2]uint32
	gate := func(_ context.Context, tx pgx.Tx, stored, target uint32) (bool, error) {
		if tx == nil {
			t.Error("the gate ran outside the rewrap transaction")
		}
		asked = append(asked, [2]uint32{stored, target})
		for _, versions := range held {
			if !slices.Contains(versions, target) {
				return false, nil
			}
		}
		return true, nil
	}
	wantEnvelope := func(step string, wantRevision int64, wantVersion int32) {
		t.Helper()
		var revision int64
		var version int32
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT envelope_revision, wrapping_key_version FROM instance_dek_envelopes WHERE singleton`).Scan(&revision, &version); err != nil {
			t.Fatalf("%s: read envelope: %v", step, err)
		}
		if revision != wantRevision || version != wantVersion {
			t.Fatalf("%s: envelope = revision %d key version %d, want %d and %d", step, revision, version, wantRevision, wantVersion)
		}
	}
	type sealedRecord struct {
		id    string
		value brewcrypto.SealedEmailIdentity
	}
	var records []sealedRecord
	everyNodeSealsAndOpens := func(step string, nodes ...*brewcrypto.InstanceDEKManager) {
		t.Helper()
		for _, node := range nodes {
			id := fmt.Sprintf("123e4567-e89b-42d3-a456-4266141740%02d", len(records))
			value, err := node.SealEmailIdentity(ctx, id, []byte("owner@example.test"))
			if err != nil {
				t.Fatalf("%s: SealEmailIdentity() error = %v", step, err)
			}
			records = append(records, sealedRecord{id, value})
		}
		for position, node := range nodes {
			for _, record := range records {
				opened, err := node.OpenEmailIdentity(ctx, record.id, record.value)
				if err != nil || string(opened) != "owner@example.test" {
					t.Fatalf("%s: node %d OpenEmailIdentity(%s) = %q: %v", step, position, record.id, opened, err)
				}
				clear(opened)
			}
		}
	}

	first := start(onOldKey)
	if err := first.Prepare(ctx); err != nil {
		t.Fatalf("Prepare(first node alone) error = %v", err)
	}
	held["first"] = []uint32{oldKey.Version}
	everyNodeSealsAndOpens("one node on the old key", first)

	second := start(onNewKey)
	held["second"] = []uint32{oldKey.Version, newKey.Version}
	if converged, err := second.PrepareWhen(ctx, gate); err != nil || converged {
		t.Fatalf("PrepareWhen(second node, first still on the old key) = %t, %v; want a held rewrap", converged, err)
	}
	if want := [][2]uint32{{oldKey.Version, newKey.Version}}; !slices.Equal(asked, want) {
		t.Fatalf("gate was asked %v, want %v", asked, want)
	}
	wantEnvelope("rewrap held", 1, 1)
	everyNodeSealsAndOpens("second node holds the new key, envelope on the old", first, second)

	first = start(onNewKey)
	held["first"] = []uint32{oldKey.Version, newKey.Version}
	if converged, err := first.PrepareWhen(ctx, gate); err != nil || !converged {
		t.Fatalf("PrepareWhen(first node restarted on the new key) = %t, %v; want the rewrap", converged, err)
	}
	wantEnvelope("every node holds the new key", 2, 2)
	everyNodeSealsAndOpens("envelope on the new key", first, second)

	// A node whose envelope is already current has nothing to decide.
	current := func(context.Context, pgx.Tx, uint32, uint32) (bool, error) {
		t.Error("the gate was asked about an envelope that is already current")
		return false, nil
	}
	if converged, err := second.RewrapWhen(ctx, current); err != nil || !converged {
		t.Fatalf("RewrapWhen(current envelope) = %t, %v; want true", converged, err)
	}
	wantEnvelope("repeat rewrap", 2, 2)
}
