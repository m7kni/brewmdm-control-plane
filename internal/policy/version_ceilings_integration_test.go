package policy

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/packageversion"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var gitCeiling = []protocol.VersionCeilingV1{{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/git"}, MaximumVersion: "2.40.1_2"}}

func withCeilings(t *testing.T, input AuthoringInput, values []protocol.VersionCeilingV1) AuthoringInput {
	t.Helper()
	result, err := input.WithVersionCeilings(values)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func ceilingActor(owner policyOwnerFixture) auth.Session {
	return auth.Session{ID: owner.sessionID, UserID: owner.userID, Scope: auth.GeneralSession}
}

func decodeV4Ceilings(t *testing.T, raw []byte) protocol.EffectivePolicyBundleV4 {
	t.Helper()
	decoded, err := protocol.DecodeEffectivePolicyTransportV4(raw, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1})
	if err != nil {
		t.Fatalf("not a v4 policy: %v", err)
	}
	return decoded
}

// Only a reader that advertises enforcement is offered a ceiling. Every other
// reader gets the rest of the same baseline, and no reader gets a v4 policy
// while there is nothing to enforce.
func TestEffectiveServesVersionCeilingsOnlyToEnforcingReaders(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx, app := t.Context(), h.ApplicationPool()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	service := NewService(app, testWrappingKeyProvider(t), audit.NewPostgresAppender())
	// Present empty term lists are signed content and must survive.
	base := safetyBearingPolicy(t).payload
	input, err := NewAuthoringInputWithUpgradeSafety(base.Formulae, base.Casks, &[]string{}, &[]protocol.EffectivePolicyBundleV2PackageReference{}, &[]string{}, base.AdministratorContact, base.UpgradeSafety)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "ceilings", withCeilings(t, input, gitCeiling))); err != nil {
		t.Fatal(err)
	}
	fetch := func(readers ...string) []byte {
		t.Helper()
		token := endpoint.SessionTokenDigest(device.tokenDigest)
		if len(readers) > 0 {
			token = mintPolicyReaderSession(t, h, device, readers)
		}
		raw, err := service.Effective(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		again, err := service.Effective(ctx, token)
		if err != nil || !bytes.Equal(raw, again) {
			t.Fatalf("stored readback differs: %v", err)
		}
		return raw
	}
	for _, readers := range [][]string{nil, {deviceauthv2.UpgradeSafetyReaderCapabilityV1}} {
		raw := fetch(readers...)
		decoded, err := protocol.DecodeEffectivePolicyTransportV2(raw)
		if err != nil || decoded.BaselineRevision != 1 || bytes.Contains(raw, []byte("versionCeilings")) {
			t.Fatalf("reader %v was not served the v2 policy without ceilings: %v", readers, err)
		}
	}
	for _, readers := range [][]string{{deviceauthv2.VersionCeilingsEnforcementCapabilityV1}, {deviceauthv2.UpgradeSafetyReaderCapabilityV1, deviceauthv2.VersionCeilingsEnforcementCapabilityV1}} {
		raw := fetch(readers...)
		decoded := decodeV4Ceilings(t, raw)
		if !slices.Equal(decoded.Payload.VersionCeilings, gitCeiling) || decoded.BaselineRevision != 1 || decoded.DeviceID != device.deviceID {
			t.Fatalf("v4 policy = %+v", decoded)
		}
		if hasUpgradeSafety(t, raw) != (len(readers) == 2) {
			t.Fatal("upgrade safety no longer follows its own capability")
		}
		if decoded.Payload.ForbiddenLicences == nil || decoded.Payload.ForbiddenPackages == nil || decoded.Payload.AllowedTaps == nil || decoded.Payload.AdministratorContact == nil {
			t.Fatal("inherited signed terms were dropped")
		}
	}

	// A ceiling set that is not the one signed for the stored bundle is refused.
	enforcing := mintPolicyReaderSession(t, h, device, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1, deviceauthv2.VersionCeilingsEnforcementCapabilityV1})
	if _, err := app.Exec(ctx, `UPDATE policy_version_ceilings SET maximum_version='9'`); err == nil {
		t.Fatal("the application role rewrote a signed ceiling")
	}
	if _, err := app.Exec(ctx, `DELETE FROM policy_version_ceilings`); err == nil {
		t.Fatal("the application role deleted a signed ceiling")
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE policy_version_ceilings SET maximum_version='9'`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Effective(ctx, enforcing); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("stored bundle with other ceilings = %v, want unavailable", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM policy_version_ceilings`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Effective(ctx, enforcing); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("stored v4 bundle with no ceilings = %v, want unavailable", err)
	}
}

// Activations that say nothing about ceilings keep them, for the fleet and for
// a scoped policy; only an explicit set changes them, and an empty one removes
// them and returns enforcing readers to the ordinary policy.
func TestActivationKeepsVersionCeilingsUntilTheyAreRemoved(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx, app := t.Context(), h.ApplicationPool()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	service := NewService(app, testWrappingKeyProvider(t), audit.NewPostgresAppender())
	plain := testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Open)
	activate := func(expected uint64, key string, input AuthoringInput) {
		t.Helper()
		if _, err := service.Activate(ctx, testActivationRequest(t, owner, expected, key, input)); err != nil {
			t.Fatal(err)
		}
	}
	enforcing := mintPolicyReaderSession(t, h, device, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1})
	ceilings := func() []protocol.VersionCeilingV1 {
		t.Helper()
		raw, err := service.Effective(ctx, enforcing)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := protocol.DecodeEffectivePolicyTransportV2(raw); err == nil {
			return nil
		}
		return decodeV4Ceilings(t, raw).Payload.VersionCeilings
	}
	activate(0, "first", safetyBearingPolicy(t))
	authored, err := service.VersionCeilingAuthoring(ctx, ceilingActor(owner), 1, gitCeiling)
	if err != nil {
		t.Fatal(err)
	}
	activate(1, "hold", authored)
	if got := ceilings(); !slices.Equal(got, gitCeiling) {
		t.Fatalf("ceilings after the hold = %v", got)
	}
	var before, after []byte
	if err := app.QueryRow(ctx, `SELECT (SELECT canonical_payload FROM policy_baselines WHERE revision=1),(SELECT canonical_payload FROM policy_baselines WHERE revision=2)`).Scan(&before, &after); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("a ceiling edit changed other policy: %v", err)
	}
	activate(2, "unrelated", plain)
	if got := ceilings(); !slices.Equal(got, gitCeiling) {
		t.Fatalf("an unrelated activation changed the ceilings to %v", got)
	}
	scoped, err := NewScopedActivationRequest(testActivationRequest(t, owner, 3, "scoped", plain), Selector{Kind: SelectorDevice, DeviceID: device.deviceID})
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := service.ActivateScoped(ctx, scoped); err != nil || receipt.Revision != 4 {
		t.Fatalf("scoped activation = %+v, %v", receipt, err)
	}
	if got := ceilings(); !slices.Equal(got, gitCeiling) {
		t.Fatalf("a scoped activation lifted the ceilings to %v", got)
	}
	// Publish the removal to the scope that governs the device.
	removal, err := NewScopedActivationRequest(testActivationRequest(t, owner, 3, "scoped-removal", withCeilings(t, plain, []protocol.VersionCeilingV1{})), Selector{Kind: SelectorDevice, DeviceID: device.deviceID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ActivateScoped(ctx, removal); err != nil {
		t.Fatal(err)
	}
	if got := ceilings(); got != nil {
		t.Fatalf("ceilings after removal = %v", got)
	}
	// The fleet set is untouched by a scoped removal.
	var fleet int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM policy_version_ceilings WHERE baseline_revision=(SELECT current_baseline_revision FROM policy_state)`).Scan(&fleet); err != nil || fleet != 1 {
		t.Fatalf("fleet ceilings = %d, %v", fleet, err)
	}
}

func TestVersionCeilingAuthoringRefusesWhatItCannotSign(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx := t.Context()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	service := NewService(h.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	incomparable := []protocol.VersionCeilingV1{{Package: gitCeiling[0].Package, MaximumVersion: "2.40-rc1"}}
	if _, err := service.VersionCeilingAuthoring(ctx, ceilingActor(owner), 0, incomparable); !errors.Is(err, ErrActivationInvalid) {
		t.Fatalf("incomparable ceiling = %v, want invalid", err)
	}
	if _, err := service.VersionCeilingAuthoring(ctx, ceilingActor(owner), 5, gitCeiling); !errors.Is(err, ErrActivationConflict) {
		t.Fatalf("absent revision = %v, want conflict", err)
	}
	first, err := service.VersionCeilingAuthoring(ctx, ceilingActor(owner), 0, gitCeiling)
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "first-ceilings", first)); err != nil || receipt.Revision != 1 {
		t.Fatalf("first baseline = %+v, %v", receipt, err)
	}
	// Authored against revision 1 while another edit published revision 2.
	stale, err := service.VersionCeilingAuthoring(ctx, ceilingActor(owner), 1, []protocol.VersionCeilingV1{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "other-edit", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Open))); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "stale-ceilings-"+uuid.NewString(), stale)); !errors.Is(err, ErrActivationConflict) {
		t.Fatalf("stale ceiling edit = %v, want conflict", err)
	}
}

// Only a caller that may activate learns which baselines exist or whether a set
// could be signed.
func TestVersionCeilingAuthoringChecksTheOwnerBeforeTheBaseline(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx := t.Context()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	service := NewService(h.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "first", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Open))); err != nil {
		t.Fatal(err)
	}
	incomparable := []protocol.VersionCeilingV1{{Package: gitCeiling[0].Package, MaximumVersion: "2.40-rc1"}}
	signedOut := owner
	signedOut.sessionID = uuid.NewString()
	for _, test := range []struct {
		name  string
		actor auth.Session
	}{
		{"operator", ceilingActor(seedPolicyOwner(ctx, t, h, "operator", "general", true, true))},
		{"owner with no provider identity", ceilingActor(seedPolicyOwner(ctx, t, h, "owner", "general", true, false))},
		{"no such session", ceilingActor(signedOut)},
		{"no identity", auth.Session{}},
	} {
		for _, request := range []struct {
			revision uint64
			values   []protocol.VersionCeilingV1
		}{{1, gitCeiling}, {5, gitCeiling}, {1, incomparable}} {
			if _, err := service.VersionCeilingAuthoring(ctx, test.actor, request.revision, request.values); !errors.Is(err, ErrActivationForbidden) {
				t.Errorf("%s at revision %d = %v, want forbidden", test.name, request.revision, err)
			}
		}
	}
	if _, err := service.VersionCeilingAuthoring(ctx, ceilingActor(owner), 1, gitCeiling); err != nil {
		t.Errorf("owner = %v", err)
	}
}

// A policy and a ceiling set can each be deliverable alone and not together.
// Publication refuses the pair instead of leaving enforcing endpoints with a
// baseline nobody can deliver to them.
func TestPublicationRefusesCeilingsNoEndpointCouldReceive(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx, app := t.Context(), h.ApplicationPool()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	service := NewService(app, testWrappingKeyProvider(t), audit.NewPostgresAppender())
	prohibited := make([]string, 0, 2000)
	for i := range cap(prohibited) {
		prohibited = append(prohibited, fmt.Sprintf("homebrew/core/p%04d", i))
	}
	large, err := NewAuthoringInput(
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Prohibited: prohibited},
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	)
	if err != nil {
		t.Fatal(err)
	}
	ceilings := make([]protocol.VersionCeilingV1, 0, packageversion.VersionCeilingsEntriesV1)
	for i := range cap(ceilings) {
		ceilings = append(ceilings, protocol.VersionCeilingV1{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: fmt.Sprintf("homebrew/core/c%04d", i)}, MaximumVersion: "1"})
	}
	baselines := func() int {
		t.Helper()
		var count int
		if err := app.QueryRow(ctx, `SELECT count(*) FROM policy_baselines`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	enforcing := mintPolicyReaderSession(t, h, device, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1})
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "large", large)); err != nil {
		t.Fatalf("the large policy alone: %v", err)
	}
	together, err := service.VersionCeilingAuthoring(ctx, ceilingActor(owner), 1, ceilings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "together", together)); !errors.Is(err, ErrActivationInvalid) || baselines() != 1 {
		t.Fatalf("undeliverable ceilings = %v with %d baselines, want invalid and nothing published", err, baselines())
	}
	scoped, err := NewScopedActivationRequest(testActivationRequest(t, owner, 1, "together-scoped", together), Selector{Kind: SelectorDevice, DeviceID: device.deviceID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ActivateScoped(ctx, scoped); !errors.Is(err, ErrActivationInvalid) || baselines() != 1 {
		t.Fatalf("undeliverable scoped ceilings = %v with %d baselines, want invalid and nothing published", err, baselines())
	}
	if _, err := service.Effective(ctx, enforcing); err != nil {
		t.Fatalf("the published policy is not delivered: %v", err)
	}
	// The largest ceiling set is deliverable on its own, and the large policy
	// may not then be published over it.
	small := withCeilings(t, testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Open), ceilings)
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "ceilings", small)); err != nil {
		t.Fatalf("the largest ceiling set: %v", err)
	}
	if raw, err := service.Effective(ctx, enforcing); err != nil || len(decodeV4Ceilings(t, raw).Payload.VersionCeilings) != len(ceilings) {
		t.Fatalf("the largest ceiling set is not delivered: %v", err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 2, "carried", large)); !errors.Is(err, ErrActivationInvalid) || baselines() != 2 {
		t.Fatalf("a policy that cannot carry the ceilings = %v with %d baselines, want invalid", err, baselines())
	}
}
