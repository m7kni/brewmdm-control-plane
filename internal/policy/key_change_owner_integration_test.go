package policy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func (owner policyOwnerFixture) actor() auth.Session {
	return auth.Session{ID: owner.sessionID, UserID: owner.userID, Scope: auth.GeneralSession}
}

// storedKeys is every stored fact about the keys, to show that a refusal
// changed nothing.
func storedKeys(ctx context.Context, t *testing.T, harness *testdb.Harness) string {
	t.Helper()
	var stored string
	if err := harness.AdminPool().QueryRow(ctx, `SELECT jsonb_build_object(
		'roots', (SELECT jsonb_agg(to_jsonb(r) ORDER BY epoch) FROM policy_signing_roots r),
		'changes', (SELECT jsonb_agg(to_jsonb(c) ORDER BY from_epoch) FROM policy_key_changes c),
		'state', (SELECT to_jsonb(s) FROM policy_state s),
		'audit', (SELECT count(*) FROM audit_events WHERE event_type LIKE 'policy.signing-key.%'))::text`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	return stored
}

func signingKeyAudit(ctx context.Context, t *testing.T, harness *testdb.Harness, event string) map[string]any {
	t.Helper()
	var data []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT data FROM audit_events WHERE event_type=$1`, event).Scan(&data); err != nil {
		t.Fatalf("read %s: %v", event, err)
	}
	var facts map[string]any
	if err := json.Unmarshal(data, &facts); err != nil {
		t.Fatal(err)
	}
	return facts
}

func TestAnOwnerChangesTheSigningKeyOnceAndTheOldKeySignsForTheNew(t *testing.T) {
	harness := startKeyChangeSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	if keys, err := service.SigningKeys(ctx, owner.actor()); err != nil || len(keys.Keys) != 0 {
		t.Fatalf("keys before the first = %+v, %v", keys, err)
	}
	if err := service.ChangeSigningKey(ctx, owner.actor(), 1, nil); !errors.Is(err, ErrSigningKeyConflict) {
		t.Fatalf("change with no key yet = %v", err)
	}
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	before, err := service.SigningKeys(ctx, owner.actor())
	if err != nil || len(before.Keys) != 1 || before.Keys[0].State != signingRootActive || !before.Keys[0].Opens || before.Keys[0].Macs != 2 || before.MacsAbleToMove != 0 {
		t.Fatalf("keys = %+v, %v", before, err)
	}

	unchanged := storedKeys(ctx, t, harness)
	two := int64(2)
	for name, refused := range map[string]struct {
		actor      auth.Session
		epoch      int64
		leftBehind *int64
		want       error
	}{
		"not an administrator":            {seedPolicyOwner(ctx, t, harness, "operator", "general", true, true).actor(), 1, nil, ErrActivationForbidden},
		"no recent confirmation":          {seedPolicyOwner(ctx, t, harness, "owner", "general", false, true).actor(), 1, nil, ErrActivationForbidden},
		"another epoch":                   {owner.actor(), 2, nil, ErrSigningKeyConflict},
		"a broken chain with a good key":  {owner.actor(), 1, &two, ErrSigningKeyConflict},
		"an agent without a stored grant": {auth.Session{UserID: owner.userID, AgentGrant: &auth.AgentGrant{}}, 1, nil, ErrActivationForbidden},
	} {
		if err := service.ChangeSigningKey(ctx, refused.actor, refused.epoch, refused.leftBehind); !errors.Is(err, refused.want) {
			t.Errorf("%s: change = %v, want %v", name, err, refused.want)
		}
	}
	// A failure at any write leaves nothing behind.
	for _, write := range []string{"UPDATE ON policy_signing_roots", "INSERT ON policy_signing_roots", "UPDATE ON policy_state", "INSERT ON policy_key_changes", "INSERT ON audit_events"} {
		if _, err := harness.AdminPool().Exec(ctx, `CREATE OR REPLACE FUNCTION public.fail_test_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$;
			CREATE TRIGGER fail_test_write BEFORE `+write+` FOR EACH ROW EXECUTE FUNCTION public.fail_test_write()`); err != nil {
			t.Fatal(err)
		}
		if err := service.ChangeSigningKey(ctx, owner.actor(), 1, nil); !errors.Is(err, ErrPolicyUnavailable) {
			t.Errorf("change with a failed %s = %v", write, err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `DROP FUNCTION public.fail_test_write() CASCADE`); err != nil {
			t.Fatal(err)
		}
	}
	if after := storedKeys(ctx, t, harness); after != unchanged {
		t.Fatalf("a refused change stored something:\n%s\n%s", unchanged, after)
	}

	results := make(chan error, 2)
	for range 2 {
		go func() { results <- service.ChangeSigningKey(ctx, owner.actor(), 1, nil) }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrSigningKeyConflict) {
		t.Fatalf("two changes at once = %v and %v, want one change and one conflict", first, second)
	}

	var document, oldKey, newKey []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT change.document, old.public_key, new.public_key FROM policy_key_changes change
		JOIN policy_signing_roots old ON old.epoch=change.from_epoch JOIN policy_signing_roots new ON new.epoch=change.to_epoch`).Scan(&document, &oldKey, &newKey); err != nil {
		t.Fatal(err)
	}
	change, err := protocol.DecodePolicyTrustTransitionTransportV2(document)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	if verified, err := protocol.VerifyPolicyTrustTransitionV2(encode(oldKey), change); err != nil || !verified || change.NextPolicyRootPublicKey != encode(newKey) {
		t.Fatalf("the stored change verifies=%t, %v", verified, err)
	}
	if verified, err := protocol.VerifyPolicyTrustTransitionV2(encode(newKey), change); err == nil && verified {
		t.Fatal("the change verifies with a key that did not sign it")
	}

	after, err := service.SigningKeys(ctx, owner.actor())
	if err != nil || len(after.Keys) != 2 || after.Keys[0].Epoch != 2 || after.Keys[0].State != signingRootActive || after.Keys[0].Macs != 0 || !after.Keys[0].Opens ||
		after.Keys[1].State != signingRootRetiring || after.Keys[1].Macs != 2 || !after.Keys[1].Opens {
		t.Fatalf("keys after the change = %+v, %v", after, err)
	}
	want := map[string]any{"schemaVersion": 1.0, "epoch": 1.0, "fingerprint": before.Keys[0].Fingerprint, "devicesLeft": 2.0, "sessionId": owner.sessionID,
		"nextEpoch": 2.0, "nextFingerprint": after.Keys[0].Fingerprint, "chain": "signed"}
	if got := signingKeyAudit(ctx, t, harness, "policy.signing-key.changed"); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("audit = %v, want %v", got, want)
	}
}

func TestAnOldKeyIsRetiredOnlyWhenNoEnrolledMacHoldsIt(t *testing.T) {
	harness := startKeyChangeSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	mac := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	if err := service.ChangeSigningKey(ctx, owner.actor(), 1, nil); err != nil {
		t.Fatal(err)
	}
	unchanged := storedKeys(ctx, t, harness)
	for name, refused := range map[string]struct {
		service *Service
		actor   auth.Session
		epoch   int64
		want    error
	}{
		"the active key":         {service, owner.actor(), 2, ErrSigningKeyConflict},
		"an unknown key":         {service, owner.actor(), 9, ErrPolicyNotFound},
		"a key a Mac holds":      {service, owner.actor(), 1, ErrSigningKeyInUse},
		"a shut key a Mac holds": {serviceWithWrongKey(t, harness), owner.actor(), 1, ErrSigningKeyInUse},
		"no recent confirmation": {service, seedPolicyOwner(ctx, t, harness, "owner", "general", false, true).actor(), 1, ErrActivationForbidden},
	} {
		if err := refused.service.RetireSigningKey(ctx, refused.actor, refused.epoch); !errors.Is(err, refused.want) {
			t.Errorf("%s: retire = %v, want %v", name, err, refused.want)
		}
	}
	if after := storedKeys(ctx, t, harness); after != unchanged {
		t.Fatalf("a refused retirement stored something:\n%s\n%s", unchanged, after)
	}

	// A Mac that will never come back stops counting once it is revoked.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, mac.deviceID); err != nil {
		t.Fatal(err)
	}
	if err := service.RetireSigningKey(ctx, owner.actor(), 1); err != nil {
		t.Fatal(err)
	}
	var erased bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT num_nonnulls(nonce,ciphertext,tag)=0 FROM policy_signing_roots WHERE epoch=1`).Scan(&erased); err != nil || !erased {
		t.Fatalf("private key erased=%t, %v", erased, err)
	}
	keys, err := service.SigningKeys(ctx, owner.actor())
	if err != nil || keys.Keys[1].State != signingRootRetired || keys.Keys[1].Opens || keys.Keys[1].RetiredAt.IsZero() || keys.Keys[1].Macs != 0 {
		t.Fatalf("keys after retirement = %+v, %v", keys, err)
	}
	if err := service.RetireSigningKey(ctx, owner.actor(), 1); !errors.Is(err, ErrSigningKeyConflict) {
		t.Fatalf("second retirement = %v", err)
	}
	want := map[string]any{"schemaVersion": 1.0, "epoch": 1.0, "fingerprint": keys.Keys[1].Fingerprint, "devicesLeft": 0.0, "sessionId": owner.sessionID}
	if got := signingKeyAudit(ctx, t, harness, "policy.signing-key.retired"); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("audit = %v, want %v", got, want)
	}
}

// With the wrong wrapping key the old key cannot sign for a new one, so an
// Owner must name the Macs that stay behind, and the old sealed key is kept.
func TestALostWrappingKeyBreaksTheChainOnlyWhenTheOwnerCountsTheMacs(t *testing.T) {
	harness := startKeyChangeSchema(t)
	ctx := context.Background()
	right := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	wrong := serviceWithWrongKey(t, harness)
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	mac := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	if _, err := right.Activate(ctx, testActivationRequest(t, owner, 0, "first", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	served := fetchVerifiedPolicy(ctx, t, harness, right, mac.tokenDigest, 1)
	check := func(service *Service) error {
		return store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			return CheckActiveSigningKey(ctx, tx, service.keys)
		})
	}
	if err := check(right); err != nil {
		t.Fatalf("the right wrapping key is refused: %v", err)
	}
	if err := check(wrong); !errors.Is(err, ErrSigningKeyMismatch) {
		t.Fatalf("the wrong wrapping key = %v", err)
	}
	if keys, err := wrong.SigningKeys(ctx, owner.actor()); err != nil || len(keys.Keys) != 1 || keys.Keys[0].Opens || keys.Keys[0].Macs != 1 {
		t.Fatalf("keys = %+v, %v", keys, err)
	}
	unchanged := storedKeys(ctx, t, harness)
	none, one := int64(0), int64(1)
	for _, count := range []*int64{nil, &none} {
		if err := wrong.ChangeSigningKey(ctx, owner.actor(), 1, count); !errors.Is(err, ErrSigningKeyConflict) {
			t.Fatalf("change without the right count = %v", err)
		}
	}
	if after := storedKeys(ctx, t, harness); after != unchanged {
		t.Fatal("a refused change stored something")
	}
	sealed := func() (value []byte) {
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT nonce||ciphertext||tag FROM policy_signing_roots WHERE epoch=1`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	old := sealed()
	if err := wrong.ChangeSigningKey(ctx, owner.actor(), 1, &one); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(old, sealed()) {
		t.Fatal("the old sealed key was not kept")
	}
	var noDocument bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT document IS NULL FROM policy_key_changes`).Scan(&noDocument); err != nil || !noDocument {
		t.Fatalf("broken chain has no document=%t, %v", noDocument, err)
	}
	if got := signingKeyAudit(ctx, t, harness, "policy.signing-key.changed"); got["chain"] != "broken" || got["devicesLeft"] != 1.0 {
		t.Fatalf("audit = %v", got)
	}
	if err := check(wrong); err != nil {
		t.Fatalf("the new key does not open: %v", err)
	}
	if again := fetchVerifiedPolicy(ctx, t, harness, right, mac.tokenDigest, 1); !bytes.Equal(served, again) {
		t.Fatal("the right wrapping key no longer serves the Mac left behind")
	}
}

// A signed change moves no Mac that is enrolled already. When the wrapping key is
// lost after it, both keys are shut, so the Owner must count the Macs on both.
func TestReplacingALostKeyCountsTheMacsOnEveryKeyThatDoesNotOpen(t *testing.T) {
	harness := startKeyChangeSchema(t)
	ctx := context.Background()
	right := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	wrong := serviceWithWrongKey(t, harness)
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	if err := right.ChangeSigningKey(ctx, owner.actor(), 1, nil); err != nil {
		t.Fatal(err)
	}
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	unchanged := storedKeys(ctx, t, harness)
	for _, count := range []int64{0, 1, 2} {
		if err := wrong.ChangeSigningKey(ctx, owner.actor(), 2, &count); !errors.Is(err, ErrSigningKeyConflict) {
			t.Fatalf("a change that names %d of the 3 Macs left behind = %v, want a conflict", count, err)
		}
	}
	if after := storedKeys(ctx, t, harness); after != unchanged {
		t.Fatal("a refused change stored something")
	}
	three := int64(3)
	if err := wrong.ChangeSigningKey(ctx, owner.actor(), 2, &three); err != nil {
		t.Fatal(err)
	}
	var devicesLeft, chain string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT data->>'devicesLeft',data->>'chain' FROM audit_events
		WHERE event_type='policy.signing-key.changed' AND data->>'epoch'='2'`).Scan(&devicesLeft, &chain); err != nil || devicesLeft != "3" || chain != "broken" {
		t.Fatalf("audit names %s Macs left on a %s chain, want 3 on a broken one: %v", devicesLeft, chain, err)
	}
}

// Only trying a key tells a lost one from one that still opens. A Mac on a key
// that opens is never called lost, and a shut key that no Mac holds can end.
func TestAMacIsOnALostKeyOnlyWhileThatKeyDoesNotOpen(t *testing.T) {
	harness := startKeyChangeSchema(t)
	ctx := context.Background()
	right := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	wrong := serviceWithWrongKey(t, harness)
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	first := uuid.MustParse(seedPolicyEnrollment(ctx, t, harness, owner.userID).deviceID)
	if err := right.ChangeSigningKey(ctx, owner.actor(), 1, nil); err != nil {
		t.Fatal(err)
	}
	second := uuid.MustParse(seedPolicyEnrollment(ctx, t, harness, owner.userID).deviceID)
	// Every active device that accepts the key counts, whatever its platform.
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, second); err != nil {
		t.Fatal(err)
	}
	two := int64(2)
	if err := wrong.ChangeSigningKey(ctx, owner.actor(), 2, &two); err != nil {
		t.Fatal(err)
	}
	// Neither old key opens for this publication, so neither Mac gets its policy.
	if _, err := wrong.Activate(ctx, testActivationRequest(t, owner, 0, "first", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}
	macs := []uuid.UUID{first, second}
	split := func(keys WrappingKeyProvider) (kept []uuid.UUID, leftOut []LeftOutMac) {
		t.Helper()
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) (err error) {
			kept, leftOut, err = LeaveOutLostKeyMacs(ctx, tx, keys, macs)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return kept, leftOut
	}
	lost := []LeftOutMac{{EndpointID: first.String(), Reason: LeftOutPolicyKeyLost}, {EndpointID: second.String(), Reason: LeftOutPolicyKeyLost}}
	for name, keys := range map[string]WrappingKeyProvider{"the wrong wrapping key": wrong.keys, "no keys to try": nil} {
		if kept, leftOut := split(keys); len(kept) != 0 || !slices.Equal(leftOut, lost) {
			t.Errorf("with %s: kept %v, left out %v, want both Macs left out", name, kept, leftOut)
		}
	}
	if kept, leftOut := split(right.keys); !slices.Equal(kept, macs) || len(leftOut) != 0 {
		t.Errorf("with the right wrapping key back: kept %v, left out %v, want both Macs kept", kept, leftOut)
	}

	// The right wrapping key does not open the third key. Replacing that one
	// counts nobody: the first two open again, so their Macs are not left behind.
	unchanged := storedKeys(ctx, t, harness)
	if err := right.ChangeSigningKey(ctx, owner.actor(), 3, &two); !errors.Is(err, ErrSigningKeyConflict) {
		t.Fatalf("a change that counts Macs whose keys open = %v, want a conflict", err)
	}
	if after := storedKeys(ctx, t, harness); after != unchanged {
		t.Fatal("a refused change stored something")
	}

	if err := wrong.RetireSigningKey(ctx, owner.actor(), 1); !errors.Is(err, ErrSigningKeyInUse) {
		t.Fatalf("retire a shut key that a Mac holds = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, first); err != nil {
		t.Fatal(err)
	}
	if err := wrong.RetireSigningKey(ctx, owner.actor(), 1); err != nil {
		t.Fatalf("retire a shut key that no Mac holds = %v", err)
	}
}

func serviceWithWrongKey(t *testing.T, harness *testdb.Harness) *Service {
	t.Helper()
	keys, err := NewStaticWrappingKeyProvider(1, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender())
}
