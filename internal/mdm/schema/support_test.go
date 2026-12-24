package schema

import (
	"errors"
	"slices"
	"testing"
)

func supportTarget(change func(*Target)) Target {
	target := Target{OS: "iOS", OSVersion: "18.0", Channel: "device", Enrollment: "device", Scope: "system", Platform: "ios", ModelFamily: "iPad", SupervisionKnown: true}
	if change != nil {
		change(&target)
	}
	return target
}

// Every axis of the support tuple decides on its own: each row differs from
// the admitted target by exactly the axis its rule names.
func TestValidateSupportJudgesEveryAxis(t *testing.T) {
	yes, no := true, false
	shared := func(target *Target) { target.SharedIPad = true }
	for _, test := range []struct {
		name    string
		rule    BuilderSupport
		admits  func(*Target)
		refuses func(*Target)
		want    error
	}{
		{"introduction floor", BuilderSupport{Introduced: "18.1"}, func(target *Target) { target.OSVersion = "18.1" }, nil, nil},
		{"numeric introduction floor", BuilderSupport{Introduced: "9.0"}, nil, func(target *Target) { target.OSVersion = "8.9" }, nil},
		{"removal", BuilderSupport{Removed: "18.0"}, func(target *Target) { target.OSVersion = "17.7" }, nil, ErrRemovedAtOS},
		{"unavailable", BuilderSupport{Introduced: "n/a"}, nil, nil, ErrUnavailableOnPlatform},
		{"channel", BuilderSupport{UserChannel: &no}, nil, func(target *Target) { target.Channel = "user" }, nil},
		{"scope", BuilderSupport{AllowedScopes: []string{"system"}}, nil, func(target *Target) { target.Scope = "user" }, nil},
		{"enrolment", BuilderSupport{AllowedEnrollments: []string{"device"}}, nil, func(target *Target) { target.Enrollment = "user" }, ErrUserEnrollmentForbidden},
		{"supervised enrolment", BuilderSupport{AllowedEnrollments: []string{"supervised"}}, func(target *Target) { target.Enrollment, target.Supervised = "supervised", true }, nil, ErrSupervisionRequired},
		{"supervision unknown", BuilderSupport{Supervised: &yes}, func(target *Target) { target.Supervised = true }, func(target *Target) { target.SupervisionKnown = false }, ErrKnownSupervisionRequired},
		{"ADE", BuilderSupport{RequiresADE: &yes}, func(target *Target) { target.ADE = true }, nil, nil},
		{"Shared iPad forbidden", BuilderSupport{SharedIPadMode: "forbidden"}, nil, shared, nil},
		{"no Shared iPad scope", BuilderSupport{AllowedScopes: []string{"system"}, SharedIPadAllowedScopes: &[]string{}}, nil, shared, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.rule.OS = "iOS"
			// A rule for another platform never decides.
			support := []BuilderSupport{{OS: "macOS", Introduced: "n/a"}, test.rule}
			if !errors.Is(test.want, ErrUnavailableOnPlatform) {
				if err := ValidateSupport("the key", support, supportTarget(test.admits)); err != nil {
					t.Fatalf("admitted target refused: %v", err)
				}
			}
			err := ValidateSupport("the key", support, supportTarget(test.refuses))
			if err == nil || test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("refused target: error = %v, want %v", err, test.want)
			}
		})
	}
	if err := ValidateSupport("the key", nil, supportTarget(nil)); !errors.Is(err, ErrUnavailableOnPlatform) {
		t.Fatalf("no entry for the platform: error = %v", err)
	}
	if err := ValidateSupport("the key", []BuilderSupport{{OS: "iOS"}}, Target{OS: "iOS"}); err == nil {
		t.Fatal("an incomplete target was admitted")
	}
}

// Apple introduced app.managed on iOS and iPadOS 17.2, and an Optional offer is
// shown only through it. The floor is read from the generated catalogue, so the
// number lives in one place; this pins what Apple documents.
func TestOptionalAppsFloorIsAppManagedIntroductionOnIOS(t *testing.T) {
	if got := OptionalAppsMinimumVersion(); got != "17.2" {
		t.Fatalf("floor = %q, want 17.2", got)
	}
	for _, test := range []struct {
		version string
		below   bool
	}{
		{"16.7.10", true}, {"17.0", true}, {"17.1", true}, {"17.1.2", true}, {"17", true},
		{"17.2", false}, {"17.2.0", false}, {"17.2.1", false}, {"17.10", false}, {"18.0", false}, {"27.3", false},
		{"", false}, {"unknown", false}, {"17.", false},
	} {
		if got := BelowOptionalAppsMinimum(test.version); got != test.below {
			t.Errorf("BelowOptionalAppsMinimum(%q) = %v, want %v", test.version, got, test.below)
		}
	}
}

func TestDeclarationChoiceInheritsTheKeyAndRaisesItsFloor(t *testing.T) {
	descriptor, found, err := LookupBuilderDescriptor(BuilderFamilyDeclaration, "management.test")
	if err != nil || !found {
		t.Fatalf("descriptor found=%t err=%v", found, err)
	}
	var field BuilderField
	for _, candidate := range descriptor.Type.Fields {
		if candidate.Path == "ReturnStatus" {
			field = candidate
		}
	}
	const kind = "com.apple.configuration.management.test"
	at := func(version string) Target { return supportTarget(func(target *Target) { target.OSVersion = version }) }
	if err := ValidateDeclarationChoice(kind, field, "Installed", at("15.0")); err != nil {
		t.Fatalf("a choice as old as its key was refused: %v", err)
	}
	if err := ValidateDeclarationChoice(kind, field, "Unlocked", at("15.3")); err == nil {
		t.Fatal("a choice was admitted below its own floor")
	}
	if err := ValidateDeclarationChoice(kind, field, "Unlocked", at("15.4")); err != nil {
		t.Fatalf("a choice at its floor was refused: %v", err)
	}
	userScope := at("15.4")
	userScope.Scope = "user"
	if err := ValidateDeclarationChoice(kind, field, "Unlocked", userScope); err == nil {
		t.Fatal("a versioned choice did not inherit its key's scope rule")
	}
	if err := ValidateDeclarationChoice(kind, field, "PendingClient", at("27.0")); err == nil {
		t.Fatal("a choice the pinned schema does not list was admitted")
	}
}

// A floor for a key, value or platform the pinned schema does not have would
// never be applied.
func TestChoiceIntroductionsNamePinnedChoices(t *testing.T) {
	index, err := loadBuilderIndex()
	if err != nil {
		t.Fatal(err)
	}
	for choice, floors := range choiceIntroductions {
		found := false
		for _, entry := range index.document.Types {
			for _, field := range entry.Fields {
				if entry.Family != BuilderFamilyDeclaration || entry.PayloadType != choice.payloadType || field.Path != choice.path {
					continue
				}
				found = slices.Contains(field.Range, choice.value)
				for os, floor := range floors {
					raises := slices.ContainsFunc(field.Support, func(row BuilderSupport) bool {
						return row.OS == os && row.Introduced != "n/a" && compareVersion(floor, row.Introduced) > 0
					})
					if !raises {
						t.Errorf("%v: floor %s %s does not raise its key's", choice, os, floor)
					}
				}
			}
		}
		if !found {
			t.Errorf("%v is not a choice in the pinned schema", choice)
		}
	}
}
