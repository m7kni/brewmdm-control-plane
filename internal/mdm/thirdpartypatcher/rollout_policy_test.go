package thirdpartypatcher

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

const rolloutTestTitle = "example.editor"

func rolloutPolicyFixture() RolloutTitleInput {
	mac := RolloutMac{Enrolment: uuid.New(), Generation: 1}
	at := time.Unix(1000, 0).UTC()
	status := RolloutStatusRef{Mac: mac, Receipt: uuid.New()}
	pin := RolloutInstallerPin{Release: "fixture-release", SHA256: sha256.Sum256([]byte("fixture installer"))}
	intent := RolloutIntent{
		Publication:   1,
		Revision:      1,
		LabelRevision: 1,
		Profiles:      ProfileDigests{Preferences: strings.Repeat("1", 64), Access: strings.Repeat("2", 64)},
		Installer:     pin,
	}
	return RolloutTitleInput{
		Rollout: RolloutInput{
			Mac:        mac,
			AsOf:       at,
			OptedIn:    true,
			ScopeKnown: true,
			Matches:    []RolloutIntent{intent},
			Requirements: RolloutRequirements{
				SupportedOS: true, IssuedRights: true, ReleaseCompatible: true, SelectedFeatures: true, ManagedOnly: true,
				Installation: RolloutInstallationManaged,
			},
			SignedInstaller: pin,
			Custody:         RolloutCustodyManaged,
			LatestStatus:    status,
			Observation: RolloutObservation{
				Status: status, ObservedAt: at, State: RolloutReportedEnabled, Profiles: intent.Profiles,
				Installer: pin, LabelRevision: intent.LabelRevision,
			},
		},
		BundleID: rolloutTestTitle,
		Claims:   RolloutTitleClaims{Mac: mac, BundleID: rolloutTestTitle, PatcherHeld: true},
		Grant: RolloutTitleGrant{
			Selection: RolloutSelection{Mac: mac, Intent: intent}, BundleID: rolloutTestTitle, TeamID: "TESTTEAM01",
		},
		Build: RolloutPublisherEvidence{BundleID: "example.Editor", TeamID: "TESTTEAM01", Notarised: true},
	}
}

func TestPatcherWithdrawalDoesNotReleaseWithoutDrain(t *testing.T) {
	in := rolloutPolicyFixture()
	in.Rollout.Matches = nil
	in.Rollout.Custody = RolloutCustodyStopping
	in.Rollout.StopRequestedAt = in.Rollout.AsOf.Add(-time.Second)
	in.Rollout.Observation.State = RolloutReportedDisabled
	in.Claims.NativeAssigned = true
	decision, title := EvaluateRollout(in.Rollout), EvaluateRolloutTitle(in)
	if decision.State != RolloutWithdrawalPending || title.Owner != RolloutTitlePatcher || title.PatcherAllowed {
		t.Fatalf("disabled status without positive drain cannot release the title: %+v, %+v", decision, title)
	}
}

func TestRolloutOptInDoesNotAssignAndOptOutRetainsCustody(t *testing.T) {
	in := rolloutPolicyFixture()
	selection := in.Grant.Selection
	in.Rollout.OptedIn = false
	in.Rollout.Custody = RolloutCustodyNone
	in.Rollout.Requirements.Installation = RolloutInstallationAbsent
	if got := EvaluateRollout(in.Rollout); got.State != RolloutHeld || got.Refusal != "rollout-disabled" || got.Selection() != (RolloutSelection{}) {
		t.Fatalf("a matching assignment cannot bypass the instance opt-in: %+v", got)
	}
	in.Rollout.OptedIn = true
	in.Rollout.Matches = nil
	if got := EvaluateRollout(in.Rollout); got.State != RolloutUnassigned || got.Selection() != (RolloutSelection{}) {
		t.Fatalf("opting in cannot assign a Mac: %+v", got)
	}
	in.Rollout.OptedIn = false
	in.Rollout.Matches = []RolloutIntent{selection.Intent}
	in.Rollout.Custody = RolloutCustodyManaged
	in.Rollout.Requirements.Installation = RolloutInstallationManaged
	in.Claims.NativeAssigned = true
	for _, scopeKnown := range []bool{true, false} {
		in.Rollout.ScopeKnown = scopeKnown
		got, title := EvaluateRollout(in.Rollout), EvaluateRolloutTitle(in)
		if got.State != RolloutWithdrawalPending || got.Selection() != (RolloutSelection{}) || RecheckRollout(in.Rollout, selection) ||
			title.Owner != RolloutTitlePatcher || title.PatcherAllowed {
			t.Fatalf("opt-out must invalidate the selection without releasing custody: %+v, %+v", got, title)
		}
	}
}

func TestDormantRolloutPolicy(t *testing.T) {
	t.Run("EffectiveAssignment", func(t *testing.T) {
		in := rolloutPolicyFixture().Rollout
		intent := in.Matches[0]
		in.Matches = []RolloutIntent{intent, intent}
		got := EvaluateRollout(in)
		if got.State != RolloutEligible || got.Selection() != (RolloutSelection{Mac: in.Mac, Intent: intent}) {
			t.Fatalf("same direct and group intent should resolve to one exact selection: %+v", got)
		}
		in.Matches[1].LabelRevision++
		if got := EvaluateRollout(in); got.Refusal != "conflicting-assignments" || got.Selection() != (RolloutSelection{}) {
			t.Fatalf("distinct matching label revisions must conflict: %+v", got)
		}

		for _, tc := range []struct {
			name   string
			change func(*RolloutInput)
		}{
			{"unsupported-os", func(in *RolloutInput) { in.Requirements.SupportedOS = false }},
			{"insufficient-rights", func(in *RolloutInput) { in.Requirements.IssuedRights = false }},
			{"incompatible-release", func(in *RolloutInput) { in.Requirements.ReleaseCompatible = false }},
			{"unsupported-features", func(in *RolloutInput) { in.Requirements.SelectedFeatures = false }},
			{"unproven-managed-only-configuration", func(in *RolloutInput) { in.Requirements.ManagedOnly = false }},
			{"independently-managed", func(in *RolloutInput) { in.Requirements.Installation = RolloutInstallationIndependent }},
			{"unknown-installation-custody", func(in *RolloutInput) { in.Requirements.Installation = "" }},
			{"unknown-scope", func(in *RolloutInput) { in.ScopeKnown = false }},
			{"unknown-custody", func(in *RolloutInput) { in.Custody = "" }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := rolloutPolicyFixture().Rollout
				tc.change(&in)
				if got := EvaluateRollout(in); got.State != RolloutHeld || got.Refusal != tc.name || got.Selection() != (RolloutSelection{}) {
					t.Fatalf("incomplete or ineligible snapshot must be held: %+v", got)
				}
			})
		}
	})

	t.Run("SeparateTrustRules", func(t *testing.T) {
		in := rolloutPolicyFixture()
		if got := EvaluateRolloutTitle(in); got.Owner != RolloutTitlePatcher || !got.PatcherAllowed || got.Refusal != "" {
			t.Fatalf("an assigned notarised same-title build from the approved Team needs no build approval: %+v", got)
		}
		for _, evidence := range []RolloutPublisherEvidence{
			{BundleID: rolloutTestTitle, TeamID: "OTHERTEAM1", Notarised: true},
			{BundleID: "example.other", TeamID: in.Grant.TeamID, Notarised: true},
			{BundleID: rolloutTestTitle, TeamID: in.Grant.TeamID},
		} {
			input := in
			input.Build = evidence
			if got := EvaluateRolloutTitle(input); got.Owner != RolloutTitlePatcher || got.PatcherAllowed || got.Refusal != "unverified-title-publisher" {
				t.Fatalf("unverified title build must be held without releasing custody: %+v", got)
			}
		}
		badPins := []RolloutInstallerPin{in.Rollout.SignedInstaller, in.Rollout.SignedInstaller, {}}
		badPins[0].SHA256[0] ^= 1
		badPins[1].Release = "other-release"
		for _, pin := range badPins {
			input := in.Rollout
			input.SignedInstaller = pin
			if got := EvaluateRollout(input); got.State != RolloutHeld || got.Refusal != "unverified-installer-pin" {
				t.Fatalf("publisher trust must not substitute for the exact signed patcher installer pin: %+v", got)
			}
		}
		in.Rollout.Observation.Profiles.Access = ""
		if got := EvaluateRolloutTitle(in); got.PatcherAllowed || got.Refusal != "unproven-applied-configuration" {
			t.Fatalf("missing selected access payload must not admit work: %+v", got)
		}
	})

	t.Run("TitleOwnerHandover", func(t *testing.T) {
		in := rolloutPolicyFixture()
		in.Claims.NativeAssigned = true
		if got := EvaluateRolloutTitle(in); got.Owner != RolloutTitlePatcher || got.PatcherAllowed || got.Refusal != "conflicting-title-claims" {
			t.Fatalf("retained patcher owner must block both sides of a conflicting handover: %+v", got)
		}
		in.Claims.PatcherHeld = false
		in.Claims.StoreAssigned = true
		if got := EvaluateRolloutTitle(in); got.Owner != "" || got.PatcherAllowed || got.Refusal != "conflicting-title-claims" {
			t.Fatalf("simultaneous unheld claims must not select a winner: %+v", got)
		}
		in.Claims.NativeAssigned = false
		in.BundleID = "example.other"
		if got := EvaluateRolloutTitle(in); got.Owner != "" || got.PatcherAllowed || got.Refusal != "unknown-title-claims" {
			t.Fatalf("another title's claims cannot establish ownership: %+v", got)
		}
		in.Claims.BundleID = in.BundleID
		in.Build.BundleID = in.BundleID
		if got := EvaluateRolloutTitle(in); got.Owner != RolloutTitleStore || got.PatcherAllowed || got.Refusal != "" {
			t.Fatalf("valid publisher of an unassigned title cannot displace the licensed store: %+v", got)
		}
		in.Claims.Mac.Generation++
		if got := EvaluateRolloutTitle(in); got.Owner != "" || got.PatcherAllowed || got.Refusal != "unknown-title-claims" {
			t.Fatalf("claim read from another generation must not grant ownership: %+v", got)
		}
	})

	t.Run("RecheckAndReplay", func(t *testing.T) {
		in := rolloutPolicyFixture().Rollout
		selected := EvaluateRollout(in).Selection()
		for range 2 {
			if !RecheckRollout(in, selected) {
				t.Fatal("unchanged scope must recognise the exact same selection on retry")
			}
		}
		in.Matches[0].Revision++
		in.Matches[0].Profiles.Preferences = strings.Repeat("3", 64)
		d := EvaluateRollout(in)
		if d.Desired.Profiles == d.Observed.Profiles || d.Observed.Profiles != selected.Intent.Profiles || RecheckRollout(in, selected) {
			t.Fatalf("new desired policy must not overwrite observed versions or reuse old selection: %+v", d)
		}
		selected = d.Selection()
		in.Mac.Generation++
		if got := EvaluateRollout(in); !got.Observed.ObservedAt.IsZero() || RecheckRollout(in, selected) {
			t.Fatalf("generation change must refuse old selection and not carry forward observed state: %+v", got)
		}
	})

	t.Run("WithdrawalNeedsExactStopAndDrain", func(t *testing.T) {
		in := rolloutPolicyFixture()
		in.Rollout.Matches = nil
		if got := EvaluateRollout(in.Rollout); got.State != RolloutWithdrawalPending {
			t.Fatalf("opt-out must start pending even with known prior management: %+v", got)
		}
		in.Rollout.Custody = RolloutCustodyStopping
		in.Rollout.StopRequestedAt = in.Rollout.AsOf.Add(-3 * time.Second)
		in.Rollout.StopInstaller = in.Grant.Selection.Intent.Installer
		// A new release became desired while the old installer was stopping.
		next := in.Grant.Selection.Intent
		next.Installer.Release = "next-release"
		in.Rollout.Matches = []RolloutIntent{next}
		in.Claims.NativeAssigned = true
		status := func(at time.Time, state RolloutReportedState) RolloutObservation {
			return RolloutObservation{
				Status: RolloutStatusRef{Mac: in.Rollout.Mac, Receipt: uuid.New()}, ObservedAt: at, State: state,
				Installer: in.Rollout.StopInstaller, WorkDrained: state == RolloutReportedDisabled,
			}
		}
		at := in.Rollout.AsOf
		t2 := status(at.Add(-2*time.Second), RolloutReportedDisabled)
		t3 := status(at.Add(-time.Second), RolloutReportedEnabled)
		t4 := status(at, RolloutReportedDisabled)
		old := status(in.Rollout.StopRequestedAt, RolloutReportedDisabled)
		wrongGeneration := status(at, RolloutReportedDisabled)
		wrongGeneration.Status.Mac.Generation++
		wrongEnrolment := status(at, RolloutReportedDisabled)
		wrongEnrolment.Status.Mac.Enrolment = uuid.New()
		future := status(at.Add(time.Second), RolloutReportedDisabled)
		noDrain, wrongRelease, wrongDigest := t4, t4, t4
		noDrain.WorkDrained = false
		wrongRelease.Installer = next.Installer
		wrongDigest.Installer.SHA256[0] ^= 1
		for _, tc := range []struct {
			name        string
			latest      RolloutStatusRef
			observation RolloutObservation
			observed    RolloutStatusRef
		}{
			{name: "missing-report", latest: t3.Status},
			{name: "latest-enabled", latest: t3.Status, observation: t3, observed: t3.Status},
			{name: "superseded-disabled-arrives-late", latest: t3.Status, observation: t2},
			{name: "latest-order-unknown", observation: t2},
			{name: "pre-withdrawal", latest: old.Status, observation: old, observed: old.Status},
			{name: "wrong-generation", latest: wrongGeneration.Status, observation: wrongGeneration},
			{name: "wrong-enrolment", latest: wrongEnrolment.Status, observation: wrongEnrolment},
			{name: "future-observation", latest: future.Status, observation: future},
			{name: "disabled-without-drain", latest: noDrain.Status, observation: noDrain, observed: noDrain.Status},
			{name: "different-release", latest: wrongRelease.Status, observation: wrongRelease, observed: wrongRelease.Status},
			{name: "different-installer-digest", latest: wrongDigest.Status, observation: wrongDigest, observed: wrongDigest.Status},
		} {
			t.Run(tc.name, func(t *testing.T) {
				input := in
				input.Rollout.LatestStatus = tc.latest
				input.Rollout.Observation = tc.observation
				d := EvaluateRollout(input.Rollout)
				title := EvaluateRolloutTitle(input)
				if d.State != RolloutWithdrawalPending || d.Observed.Status != tc.observed || title.Owner != RolloutTitlePatcher || title.PatcherAllowed {
					t.Fatalf("ineligible stop evidence must preserve the claim and pending state: %+v, %+v", d, title)
				}
			})
		}
		t.Run("current-exact-stop-and-drain", func(t *testing.T) {
			in.Rollout.LatestStatus = t4.Status
			in.Rollout.Observation = t4
			d := EvaluateRollout(in.Rollout)
			title := EvaluateRolloutTitle(in)
			if d.State != RolloutWithdrawn || d.Observed.Status != t4.Status || title.Owner != RolloutTitleNative || title.PatcherAllowed {
				t.Fatalf("only current post-request stop and drain allows server handover: %+v, %+v", d, title)
			}
		})
	})

	t.Run("ScopedLifecycle", func(t *testing.T) {
		in := rolloutPolicyFixture().Rollout
		out := RolloutInput{Mac: RolloutMac{Enrolment: uuid.New(), Generation: 1}, AsOf: in.AsOf, OptedIn: true, ScopeKnown: true, Custody: RolloutCustodyNone}
		assertScope := func(step string, want RolloutState) {
			t.Helper()
			if targeted, excluded := EvaluateRollout(in), EvaluateRollout(out); targeted.State != want || excluded.State != RolloutUnassigned || excluded.Selection() != (RolloutSelection{}) {
				t.Fatalf("%s: only the scoped Mac can change, got scoped=%+v excluded=%+v", step, targeted, excluded)
			}
		}
		in.Custody = RolloutCustodyNone
		in.Requirements.Installation = RolloutInstallationAbsent
		in.Observation = RolloutObservation{}
		assertScope("initial enable", RolloutEligible)
		in.Custody = RolloutCustodyManaged
		in.Requirements.Installation = RolloutInstallationManaged
		in.Matches[0].Publication++
		in.Matches[0].Revision++
		in.Matches[0].Profiles.Preferences = strings.Repeat("4", 64)
		assertScope("profile edit", RolloutEligible)
		in.Matches[0].Installer = RolloutInstallerPin{Release: "next-release", SHA256: sha256.Sum256([]byte("next fixture installer"))}
		assertScope("upgrade before exact verification", RolloutHeld)
		in.SignedInstaller = in.Matches[0].Installer
		assertScope("verified upgrade", RolloutEligible)
		selected := EvaluateRollout(in).Selection()
		in.Matches = nil
		assertScope("group removal", RolloutWithdrawalPending)
		if RecheckRollout(in, selected) {
			t.Fatal("membership loss must invalidate the earlier selection")
		}
		in.Custody = RolloutCustodyStopping
		in.StopRequestedAt = in.AsOf.Add(-time.Second)
		in.StopInstaller = selected.Intent.Installer
		assertScope("opt-out pending", RolloutWithdrawalPending)
		in.LatestStatus = RolloutStatusRef{Mac: in.Mac, Receipt: uuid.New()}
		in.Observation = RolloutObservation{Status: in.LatestStatus, ObservedAt: in.AsOf,
			State: RolloutReportedDisabled, Installer: in.StopInstaller, WorkDrained: true}
		assertScope("opt-out observed", RolloutWithdrawn)
	})
}
