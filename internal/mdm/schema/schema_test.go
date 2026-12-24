package schema

import (
	"errors"
	"testing"
)

func TestGeneratedFamilyCoverage(t *testing.T) {
	want := map[Family]int{
		FamilyCommand:     67,
		FamilyCheckIn:     9,
		FamilyProfile:     127,
		FamilyDeclaration: 66,
		FamilyStatusItem:  65,
		FamilyError:       5,
	}
	for family, count := range want {
		if FamilyCounts[family] != count {
			t.Errorf("%s count = %d, want %d", family, FamilyCounts[family], count)
		}
	}
}

func TestValidateBoundaries(t *testing.T) {
	device := Target{OS: "macOS", OSVersion: "14.0", Channel: "device", Enrollment: "device", Scope: "system"}
	if err := Validate(FamilyCommand, "DeviceInformation", device); err != nil {
		t.Fatalf("device information on supported device = %v", err)
	}
	if err := Validate(FamilyCommand, "DeviceInformation", Target{OS: "macOS", OSVersion: "10.6", Channel: "device", Enrollment: "device", Scope: "system"}); err == nil {
		t.Fatal("device information before its introduced version was accepted")
	}
	if err := ValidateKey(FamilyCheckIn, "TokenUpdate", "UDID", Target{OS: "macOS", OSVersion: "14.0", Channel: "device", Enrollment: "user", Scope: "system"}); err == nil {
		t.Fatal("UDID for user enrolment was accepted")
	}
	if err := Validate(FamilyDeclaration, "com.apple.configuration.safari.extensions.settings", Target{OS: "macOS", OSVersion: "15.0", Channel: "device", Enrollment: "supervised", Scope: "system"}); err == nil {
		t.Fatal("declaration with a user-only scope was accepted for system scope")
	}
}

func TestValidateAllowsDeprecatedUntilRemoved(t *testing.T) {
	deprecated := Item{Name: "Deprecated", Support: []Support{{OS: "macOS", Introduced: "13.0", Deprecated: "14.0"}}}
	if err := deprecated.validate(Target{OS: "macOS", OSVersion: "14.0"}); err != nil {
		t.Fatalf("deprecated item = %v, want accepted until removed", err)
	}
	removed := Item{Name: "Removed", Support: []Support{{OS: "macOS", Introduced: "13.0", Deprecated: "14.0", Removed: "15.0"}}}
	if err := removed.validate(Target{OS: "macOS", OSVersion: "15.0"}); err == nil {
		t.Fatal("removed item was accepted")
	}
}

func TestRequiredAccessRightComesFromGeneratedCommandMetadata(t *testing.T) {
	target := Target{OS: "macOS", OSVersion: "14.0", Channel: "device", Enrollment: "device", Scope: "system"}
	for command, want := range map[string]string{
		"SecurityInfo":                 "AllowQuerySecurity",
		"ProfileList":                  "AllowInspection",
		"CertificateList":              "AllowInspection",
		"InstalledApplicationList":     "AllowQueryApplications",
		"InstallEnterpriseApplication": "AllowAppInstallation",
	} {
		got, err := RequiredAccessRight(command, target)
		if err != nil || got != want {
			t.Errorf("RequiredAccessRight(%q) = %q, %v; want %q, nil", command, got, err, want)
		}
	}
	for _, command := range []string{"InstallProfile", "RemoveProfile"} {
		got, err := RequiredAccessRight(command, target)
		if err != nil || got != "AllowInstallationRemoval" {
			t.Errorf("RequiredAccessRight(%q) = %q, %v; want AllowInstallationRemoval, nil", command, got, err)
		}
		if err := CheckAccessRight(8191, got); err != nil {
			t.Errorf("CheckAccessRight(8191, %q) = %v; want nil", got, err)
		}
	}
	for _, command := range []string{"DeviceInformation", "UserList"} {
		// UserList is supervised-only in the pinned schema; access-right lookup
		// still validates eligibility before treating Special Case as no bit.
		eligible := target
		eligible.SupervisionKnown, eligible.Supervised = true, true
		got, err := RequiredAccessRight(command, eligible)
		if err != nil || got != "" {
			t.Errorf("RequiredAccessRight(%q) = %q, %v; want empty special-case right", command, got, err)
		}
	}
}

func TestGeneratedCommandAccessRightsHaveBits(t *testing.T) {
	seen := make(map[string]bool)
	for _, item := range Items {
		if item.Family != FamilyCommand {
			continue
		}
		for _, support := range item.Support {
			switch support.AccessRight {
			case "", "None", "n/a", "Special Case":
				continue
			}
			seen[support.AccessRight] = true
			if _, ok := accessRightBits[support.AccessRight]; !ok {
				t.Errorf("generated command %s/%s names unmapped access right %q", item.Name, item.Path, support.AccessRight)
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("generated command support table contains no access rights")
	}
}

func TestCheckAccessRightDistinguishesUnmappedAndInsufficient(t *testing.T) {
	unmapped := CheckAccessRight(8191, "AllowFutureRight")
	if !errors.Is(unmapped, ErrAccessRightUnmapped) {
		t.Fatalf("CheckAccessRight unknown right = %v; want ErrAccessRightUnmapped", unmapped)
	}
	if errors.Is(unmapped, ErrAccessRightInsufficient) {
		t.Fatalf("CheckAccessRight unknown right = %v; misclassified as insufficient mask", unmapped)
	}

	insufficient := CheckAccessRight(1, "AllowQuerySecurity")
	if !errors.Is(insufficient, ErrAccessRightInsufficient) {
		t.Fatalf("CheckAccessRight missing bit = %v; want ErrAccessRightInsufficient", insufficient)
	}
	if errors.Is(insufficient, ErrAccessRightUnmapped) {
		t.Fatalf("CheckAccessRight missing bit = %v; misclassified as unmapped", insufficient)
	}
}

func TestAccessRightAliasesUseGeneratedBits(t *testing.T) {
	for alias, want := range map[string]int64{
		"DeviceLockAndRemovePasscode": 4,
		"QueryInstalledApps":          256,
	} {
		bit, ok := accessRightBits[alias]
		if !ok || bit != want {
			t.Errorf("accessRightBits[%q] = %d, %t; want %d, true", alias, bit, ok, want)
		}
		if err := CheckAccessRight(want, alias); err != nil {
			t.Errorf("CheckAccessRight(%d, %q) = %v; want nil", want, alias, err)
		}
	}
}

func TestAllowsAccessRightRejectsAnIssuedMaskWithoutTheGeneratedRight(t *testing.T) {
	if AllowsAccessRight(1, "AllowQuerySecurity") {
		t.Fatal("inspection-only mask allowed SecurityInfo")
	}
	if !AllowsAccessRight(1024, "AllowQuerySecurity") {
		t.Fatal("security mask refused SecurityInfo")
	}
	if AllowsAccessRight(32, "unknown-right") {
		t.Fatal("unknown access right was allowed")
	}
}

func TestAllowsAccessRightUsesAppleLegacyAccessRightsMasks(t *testing.T) {
	for right, bit := range map[string]int64{
		"AllowInspection":        1,
		"AllowQueryApplications": 256,
		"AllowQuerySecurity":     1024,
		"AllowAppInstallation":   4096,
	} {
		if !AllowsAccessRight(bit, right) {
			t.Errorf("mask %d did not allow %s", bit, right)
		}
		if bit > 1 && AllowsAccessRight(bit>>1, right) {
			t.Errorf("lower mask %d allowed %s", bit>>1, right)
		}
	}
}

// The keyed lookup answers for exactly the table in force: every generated item
// is found at its own key, in table order, and a replaced table is not answered
// from the previous one.
func TestItemLookupFollowsTheTable(t *testing.T) {
	seen := map[itemKey]int{}
	for position := range Items {
		item := &Items[position]
		key := itemKey{item.Family, item.Name, item.Path}
		found := itemsAt(item.Family, item.Name, item.Path)
		if seen[key] >= len(found) || found[seen[key]] != item {
			t.Fatalf("%s/%s/%s: variant %d is not at its place in the lookup", item.Family, item.Name, item.Path, seen[key])
		}
		seen[key]++
	}
	for key, count := range seen {
		if found := itemsAt(key.family, key.name, key.path); len(found) != count {
			t.Fatalf("%s/%s/%s: lookup has %d items, table has %d", key.family, key.name, key.path, len(found), count)
		}
	}

	original := Items
	t.Cleanup(func() { Items = original })
	target := Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system"}
	const only = "com.example.only"
	if err := Validate(FamilyDeclaration, only, target); err == nil {
		t.Fatal("an item outside the table was found")
	}
	Items = []Item{{Family: FamilyDeclaration, Name: only, Support: []Support{{OS: "macOS", Introduced: "14.0"}}}}
	if err := Validate(FamilyDeclaration, only, target); err != nil {
		t.Fatalf("the replaced table was not used: %v", err)
	}
	Items = nil
	if err := Validate(FamilyDeclaration, only, target); err == nil {
		t.Fatal("an empty table still answered")
	}
	Items = original
	if err := Validate(FamilyDeclaration, only, target); err == nil {
		t.Fatal("the restored table still answered from the replaced one")
	}
}

// Apple's pinned schema gives exactly one declaration type a root free-form key:
// management.properties, whose keys an administrator defines.
func TestValidateDeclarationKeyOpensOnlyTheRootWildcard(t *testing.T) {
	target := Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system"}
	const properties = "com.apple.management.properties"
	for _, key := range []string{"groups", "is-part-time", "ANY", "with space", "dotted.name", "Émile"} {
		if err := ValidateDeclarationKey(properties, key, target); err != nil {
			t.Errorf("property %q = %v", key, err)
		}
	}
	for _, refused := range []struct {
		kind, key string
		target    Target
	}{
		{properties, "", target},
		{properties, "groups", Target{OS: "macOS", OSVersion: "12.6", Channel: "device", Enrollment: "supervised", Scope: "system"}},
		{properties, "groups", Target{OS: "iOS", OSVersion: "15.0", Channel: "device", Enrollment: "supervised", Scope: "system"}},
		{"com.apple.management.organization-info", "groups", target},
		{"com.apple.management.server-capabilities", "groups", target},
		{"com.apple.management.server-capabilities", "ANY", target},
		{"com.apple.activation.simple", "groups", target},
		{"com.apple.configuration.passcode.settings", "ANY", target},
		{"com.example.unknown", "groups", target},
	} {
		if err := ValidateDeclarationKey(refused.kind, refused.key, refused.target); err == nil {
			t.Errorf("%s %s accepted key %q", refused.target.OS, refused.kind, refused.key)
		}
	}
	for _, accepted := range []struct{ kind, key string }{
		{"com.apple.management.organization-info", "Name"},
		{"com.apple.management.server-capabilities", "SupportedFeatures"},
		{"com.apple.activation.simple", "Predicate"},
	} {
		if err := ValidateDeclarationKey(accepted.kind, accepted.key, target); err != nil {
			t.Errorf("%s %s = %v", accepted.kind, accepted.key, err)
		}
	}
	wildcards := map[string]bool{}
	for _, item := range Items {
		if item.Family == FamilyDeclaration && item.Path == anyKey {
			wildcards[item.Name] = true
		}
	}
	if len(wildcards) != 1 || !wildcards[properties] {
		t.Fatalf("declaration types with a root wildcard = %v; review ValidateDeclarationKey for each", wildcards)
	}
}
