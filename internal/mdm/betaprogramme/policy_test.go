package betaprogramme

import (
	"encoding/json"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestBetaSettingsPolicyByTarget(t *testing.T) {
	mobile := schema.Target{OS: "iOS", OSVersion: "18.0", Platform: "ios", ModelFamily: "iPad", Channel: "device", Scope: "system", Enrollment: "supervised", SupervisionKnown: true, Supervised: true}
	unsupervised := mobile
	unsupervised.Enrollment, unsupervised.Supervised = "device", false
	olderMac := schema.Target{OS: "macOS", OSVersion: "15.3", Platform: "macos", ModelFamily: "Mac", Channel: "device", Scope: "system", Enrollment: "supervised", SupervisionKnown: true, Supervised: true}
	mac := olderMac
	mac.OSVersion = "15.4"
	personal := unsupervised
	personal.Enrollment = "user"
	versionOnly := mobile
	versionOnly.OSVersion, versionOnly.SupervisionKnown = "27.3", false
	wrongFamily := mobile
	wrongFamily.ModelFamily = "AppleTV"
	const material = `fixture-material`
	for _, tc := range []struct {
		name   string
		target schema.Target
		mode   PolicyMode
		os     string
		want   string
	}{
		{"unsupervised offer omits enrolment control", unsupervised, Offer, "iOS", `{"OfferPrograms":[{"Description":"Pilot","Token":"fixture-material"}]}`},
		{"supervised offer stays voluntary", mobile, Offer, "iOS", `{"ProgramEnrollment":"Allowed","OfferPrograms":[{"Description":"Pilot","Token":"fixture-material"}]}`},
		{"supervised require enrols without selecting an OS update", mobile, Require, "iOS", `{"ProgramEnrollment":"AlwaysOn","RequireProgram":{"Description":"Pilot","Token":"fixture-material"}}`},
		{"explicit disallow does not need credentials", mac, Disallow, "", `{"ProgramEnrollment":"AlwaysOff"}`},
		{"unsupervised cannot require", unsupervised, Require, "iOS", ""},
		{"unsupervised cannot disallow", unsupervised, Disallow, "", ""},
		{"user enrolment cannot offer", personal, Offer, "iOS", ""},
		{"marketing version cannot establish supervision", versionOnly, Require, "iOS", ""},
		{"marketing version cannot establish device family", wrongFamily, Offer, "iOS", ""},
		{"wrong programme platform", mac, Offer, "iOS", ""},
		{"Mac reports status before it supports beta policy", olderMac, Offer, "macOS", ""},
		{"no implicit mode", mobile, "", "iOS", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := ade.BetaProgrammeScope{OS: tc.os}
			var token []byte
			if tc.os != "" {
				scope.SeedingPeriod, token = "Pilot", []byte(material)
			}
			settings, err := SettingsForTarget(tc.target, tc.mode, scope, token)
			if tc.want == "" {
				if err == nil || settings != nil {
					t.Fatal("ineligible or unselected policy produced a payload")
				}
				return
			}
			got, marshalErr := json.Marshal(settings)
			if err != nil || marshalErr != nil || string(got) != tc.want {
				t.Fatal("eligible target did not receive the expected beta settings wire shape")
			}
		})
	}
	if payload, err := SettingsForTarget(mobile, Require, ade.BetaProgrammeScope{OS: "iOS", SeedingPeriod: "Pilot"}, nil); err == nil || payload != nil {
		t.Fatal("unavailable material became a required programme or a replacement policy")
	}
}

func TestADEBetaRequirementNeedsSeparateExplicitInstallAndCapability(t *testing.T) {
	mac := schema.Target{OS: "macOS", OSVersion: "14.5", Platform: "macos", ModelFamily: "Mac", Channel: "device", Scope: "system", Enrollment: "supervised", SupervisionKnown: true, Supervised: true, ADE: true}
	scope := ade.BetaProgrammeScope{OS: "macOS", SeedingPeriod: "Pilot"}
	older := mac
	older.OSVersion = "14.4"
	mobile := schema.Target{OS: "iOS", OSVersion: "17.5", Platform: "ios", ModelFamily: "iPad", Channel: "device", Scope: "system", Enrollment: "supervised", SupervisionKnown: true, Supervised: true, ADE: true}
	preMobile := mobile
	preMobile.OSVersion = "17.4"
	for _, tc := range []struct {
		name    string
		target  schema.Target
		mode    PolicyMode
		can     bool
		version string
		want    bool
	}{
		{"explicit version and beta-capable setup", mac, Require, true, "15.0", true},
		{"require enrolment is not require installation", mac, Require, true, "", false},
		{"offer does not install", mac, Offer, true, "15.0", false},
		{"setup capability missing", mac, Require, false, "15.0", false},
		{"setup cannot interpret RequireBetaProgram", older, Require, true, "15.0", false},
		{"already meets requested version", mac, Require, true, "14.5", false},
		{"iPad can request beta before DDM beta settings are available", mobile, Require, true, "18.0", true},
		{"iPad without the beta error field", preMobile, Require, true, "18.0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := scope
			selected.OS = tc.target.OS
			got, err := ADEBetaRequirement(tc.target, tc.mode, tc.can, tc.version, "", selected, []byte("fixture-material"))
			if !tc.want {
				if got != nil || err == nil {
					t.Fatal("ADE emitted an update without an eligible explicit choice")
				}
				return
			}
			if err != nil || got == nil || got.Code != "com.apple.softwareupdate.required" || got.Details.OSVersion != tc.version || got.Details.RequireBetaProgram == nil || got.Details.RequireBetaProgram.Description != "Pilot" || got.Details.RequireBetaProgram.Token != "fixture-material" {
				t.Fatal("missing beta update requirement on the eligible setup request")
			}
		})
	}
}
