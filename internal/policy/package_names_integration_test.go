package policy

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Homebrew reads example/homebrew-tools as example/tools and reports only the
// short name, so that is the name a Mac compares.

func formulaRef(identity string) protocol.EffectivePolicyBundleV2PackageReference {
	return protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: identity}
}

func formulaMaximum(identity, maximum string) protocol.VersionCeilingV1 {
	return protocol.VersionCeilingV1{Package: formulaRef(identity), MaximumVersion: maximum}
}

func openSection(required, prohibited []string) protocol.EffectivePolicySectionV2 {
	return protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: required, Prohibited: prohibited}
}

func TestSignedPolicyNamesPackagesAsHomebrewReportsThem(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx := t.Context()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	service := NewService(h.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	input, err := NewAuthoringInputWithTerms(
		openSection([]string{"example/homebrew-tools/widget", "homebrew/core/git"}, []string{"example/homebrew-tools/gadget", "example/tools/gadget"}),
		openSection([]string{"homebrew/homebrew-cask/firefox"}, []string{}),
		nil, &[]protocol.EffectivePolicyBundleV2PackageReference{formulaRef("example/homebrew-tools/sprocket")},
		&[]string{"example/homebrew-tools", "example/tools"})
	if err != nil {
		t.Fatal(err)
	}
	input = withCeilings(t, input, []protocol.VersionCeilingV1{formulaMaximum("example/homebrew-tools/widget", "2.0")})
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "long-names", input)); err != nil {
		t.Fatal(err)
	}
	raw, err := service.Effective(ctx, mintPolicyReaderSession(t, h, device, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1}))
	if err != nil {
		t.Fatal(err)
	}
	signed := decodeV4Ceilings(t, raw).Payload
	for _, term := range []struct {
		name      string
		got, want []string
	}{
		{"required formulae", signed.Formulae.Required, []string{"example/tools/widget", "homebrew/core/git"}},
		{"prohibited formulae", signed.Formulae.Prohibited, []string{"example/tools/gadget"}},
		{"required casks", signed.Casks.Required, []string{"homebrew/cask/firefox"}},
		{"allowed taps", signed.AllowedTaps, []string{"example/tools"}},
	} {
		if !slices.Equal(term.got, term.want) {
			t.Errorf("signed %s = %v, want %v", term.name, term.got, term.want)
		}
	}
	if want := []protocol.EffectivePolicyBundleV2PackageReference{formulaRef("example/tools/sprocket")}; !slices.Equal(signed.ForbiddenPackages, want) {
		t.Errorf("signed forbidden packages = %v, want %v", signed.ForbiddenPackages, want)
	}
	if want := []protocol.VersionCeilingV1{formulaMaximum("example/tools/widget", "2.0")}; !slices.Equal(signed.VersionCeilings, want) {
		t.Errorf("signed version ceilings = %v, want %v", signed.VersionCeilings, want)
	}
}

// Rules that disagree about one package are refused under two names as they
// are under one.
func TestAuthoringRefusesContradictionsUnderTwoNames(t *testing.T) {
	none := openSection([]string{}, []string{})
	if _, err := NewAuthoringInput(openSection([]string{"example/homebrew-tools/widget"}, []string{"example/tools/widget"}), none); !errors.Is(err, ErrActivationInvalid) {
		t.Errorf("one package required and prohibited under two names: error = %v, want ErrActivationInvalid", err)
	}
	input, err := NewAuthoringInput(openSection([]string{"example/homebrew-tools/widget"}, []string{}), none)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := input.WithVersionCeilings([]protocol.VersionCeilingV1{formulaMaximum("example/homebrew-tools/widget", "1"), formulaMaximum("example/tools/widget", "2")}); !errors.Is(err, ErrActivationInvalid) {
		t.Errorf("one package with two maximum versions: error = %v, want ErrActivationInvalid", err)
	}
	// An upgrade rule belongs to a requirement whichever name each uses.
	intent := *authoredUpgradeInput(t, "2.0", nil).upgradeSafetyIntent
	intent.Packages[0].Package = formulaRef("example/tools/widget")
	if _, err := input.withUpgradeSafetyIntent(intent); err != nil {
		t.Errorf("upgrade rule under the other name of a required package: %v", err)
	}
}

// A baseline stored before names were shortened stays as it is. The Mac gets
// one new revision with short names, then the same bytes again.
func TestStoredLongNamesAreSignedAgainOnce(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx, admin := t.Context(), h.MigrationPool()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	service := NewService(h.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	payload := protocol.EffectivePolicyPayloadV2{
		SchemaRevision: effectivePolicyPayloadSchema,
		// The gadget rules did not contradict each other until they shared a name.
		Formulae:    openSection([]string{"example/homebrew-tools/gadget", "example/homebrew-tools/widget"}, []string{"example/tools/gadget"}),
		Casks:       openSection([]string{}, []string{}),
		AllowedTaps: &[]string{"example/homebrew-tools"},
	}
	stored, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "stored", AuthoringInput{payload: payload, canonical: stored})); err != nil {
		t.Fatal(err)
	}
	// The bundle signed at activation must carry the long names too, as one
	// signed by an earlier server does.
	var transport []byte
	if err := admin.QueryRow(ctx, `SELECT transport FROM policy_effective_bundles WHERE device_id=$1`, device.deviceID).Scan(&transport); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(transport, []byte("example/homebrew-tools")) {
		transport = bytes.ReplaceAll(transport, []byte("example/tools"), []byte("example/homebrew-tools"))
		if _, err := admin.Exec(ctx, `UPDATE policy_effective_bundles SET transport=$2,transport_digest=sha256($2) WHERE device_id=$1`, device.deviceID, transport); err != nil {
			t.Fatal(err)
		}
	}
	first, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatalf("policy stored under long names was not served: %v", err)
	}
	signed, err := protocol.DecodeEffectivePolicyTransportV2(first)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(signed.Payload.Formulae.Required, []string{"example/tools/widget"}) || !slices.Equal(signed.Payload.Formulae.Prohibited, []string{"example/tools/gadget"}) || signed.Payload.AllowedTaps == nil || !slices.Equal(*signed.Payload.AllowedTaps, []string{"example/tools"}) {
		t.Fatalf("stored policy served with long names: required %v, prohibited %v, taps %v", signed.Payload.Formulae.Required, signed.Payload.Formulae.Prohibited, signed.Payload.AllowedTaps)
	}
	again, err := service.Effective(ctx, device.tokenDigest)
	if err != nil || !bytes.Equal(first, again) || signed.EffectiveRevision != 2 {
		t.Fatalf("revision %d was signed again: %v", signed.EffectiveRevision, err)
	}
	var kept []byte
	if err := admin.QueryRow(ctx, `SELECT canonical_payload FROM policy_baselines WHERE revision=1`).Scan(&kept); err != nil || !bytes.Equal(kept, stored) {
		t.Fatalf("the stored baseline was rewritten: %v", err)
	}

	// Two stored maximums for one package hold it at the lower one.
	if _, err := admin.Exec(ctx, `INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version)
		VALUES(1,'formula','example/homebrew-tools/widget','1.10'),(1,'formula','example/tools/widget','1.9')`); err != nil {
		t.Fatal(err)
	}
	raw, err := service.Effective(ctx, mintPolicyReaderSession(t, h, device, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1}))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := decodeV4Ceilings(t, raw).Payload.VersionCeilings, []protocol.VersionCeilingV1{formulaMaximum("example/tools/widget", "1.9")}; !slices.Equal(got, want) {
		t.Fatalf("stored version ceilings = %v, want %v", got, want)
	}
}

func TestShortNamesAreNotSignedAgain(t *testing.T) {
	t.Parallel()
	h := startPolicySchema(t)
	ctx := t.Context()
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, h, owner.userID)
	service := NewService(h.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	input, err := NewAuthoringInputWithTerms(openSection([]string{"example/tools/widget"}, []string{}), openSection([]string{}, []string{}), nil, nil, &[]string{"example/tools"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "short", input)); err != nil {
		t.Fatal(err)
	}
	var signed []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transport FROM policy_effective_bundles WHERE device_id=$1`, device.deviceID).Scan(&signed); err != nil {
		t.Fatal(err)
	}
	got, err := service.Effective(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
	if err != nil || !bytes.Equal(got, signed) {
		t.Fatalf("a policy already under short names was signed again: %v", err)
	}
}
