package policy

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// A Linux device takes the formula terms of a policy and none of its cask
// terms. Everything else, taps and licences included, applies to both.

func isLinuxDevice(ctx context.Context, tx pgx.Tx, device uuid.UUID) (bool, error) {
	switch err := targetplatform.RequireNoLinux(ctx, tx, []uuid.UUID{device}); {
	case errors.Is(err, targetplatform.ErrLinux):
		return true, nil
	case err != nil:
		return false, ErrPolicyUnavailable
	}
	return false, nil
}

// linuxPayload is the payload signed for a Linux device. The protocol requires
// both package sections, so the cask one is left open and empty.
func linuxPayload(payload protocol.EffectivePolicyPayloadV2) protocol.EffectivePolicyPayloadV2 {
	payload.Casks = protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Prohibited: []string{}, Required: []string{}}
	if payload.ForbiddenPackages != nil {
		// A present empty list is signed content, so it stays non-nil.
		kept := slices.DeleteFunc(append([]protocol.EffectivePolicyBundleV2PackageReference{}, (*payload.ForbiddenPackages)...), func(reference protocol.EffectivePolicyBundleV2PackageReference) bool {
			return reference.Kind == protocol.EffectivePolicyBundleV2PackageReferenceKindCask
		})
		payload.ForbiddenPackages = &kept
	}
	if payload.UpgradeSafety != nil {
		safety := *payload.UpgradeSafety
		safety.Packages = slices.DeleteFunc(append([]protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{}, safety.Packages...), func(rule protocol.EffectivePolicyBundleV2UpgradeSafetyPackage) bool {
			return rule.Package.Kind == protocol.EffectivePolicyBundleV2PackageReferenceKindCask
		})
		payload.UpgradeSafety = &safety
	}
	return payload
}

func linuxCeilings(ceilings []protocol.VersionCeilingV1) []protocol.VersionCeilingV1 {
	return slices.DeleteFunc(slices.Clone(ceilings), func(ceiling protocol.VersionCeilingV1) bool {
		return ceiling.Package.Kind == protocol.EffectivePolicyBundleV2PackageReferenceKindCask
	})
}

// omitCaskEntries splits an explanation of an authored payload into what a
// Linux device receives and the cask terms it does not. Paths keep the authored
// list positions.
func omitCaskEntries(entries []EffectivePolicyExplanationEntry) ([]EffectivePolicyExplanationEntry, []EffectivePolicyExplanationOmission) {
	// A list entry names its own package kind; every field of it goes with it.
	caskRules := []string{}
	for _, entry := range entries {
		if rule, found := strings.CutSuffix(entry.Path, ".kind"); found && string(entry.Value) == strconv.Quote("cask") {
			caskRules = append(caskRules, strings.TrimSuffix(rule, ".package")+".")
		}
	}
	delivered := []EffectivePolicyExplanationEntry{}
	var omitted []EffectivePolicyExplanationOmission
	for _, entry := range entries {
		if strings.HasPrefix(entry.Path, "casks.") || slices.ContainsFunc(caskRules, func(rule string) bool { return strings.HasPrefix(entry.Path, rule) }) {
			omitted = append(omitted, EffectivePolicyExplanationOmission{Path: entry.Path, Value: entry.Value, Reason: targetplatform.SkipReasonPlatform})
			continue
		}
		delivered = append(delivered, entry)
	}
	return delivered, omitted
}
