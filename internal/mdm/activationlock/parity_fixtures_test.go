package activationlock

// BMC-0383: the command fixtures under internal/mdm/schema/testdata/parity run through policyEligible,
// the check the activation-lock policy route applies to a persisted target and issued access rights.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

const parityFixtureGlob = "../schema/testdata/parity/*.json"

type parityCommandFixture struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Expect string `json:"expect"`
	Error  string `json:"error"`
	Target struct {
		OS               string `json:"os"`
		OSVersion        string `json:"osVersion"`
		Channel          string `json:"channel"`
		Enrollment       string `json:"enrollment"`
		Scope            string `json:"scope"`
		Platform         string `json:"platform"`
		ModelFamily      string `json:"modelFamily"`
		SupervisionKnown bool   `json:"supervisionKnown"`
		Supervised       bool   `json:"supervised"`
		ADE              bool   `json:"ade"`
	} `json:"target"`
	Command *struct {
		RequestType  string   `json:"requestType"`
		AccessRights []string `json:"accessRights"`
	} `json:"command"`
}

func TestParityCommandFixturesThroughPolicyEligible(t *testing.T) {
	paths, err := filepath.Glob(parityFixtureGlob)
	if err != nil || len(paths) == 0 {
		t.Fatalf("no parity fixtures (err=%v)", err)
	}
	sort.Strings(paths)
	ran, refused := 0, 0
	for _, path := range paths {
		raw, err := os.ReadFile(path) // #nosec G304 -- paths come from a glob of the test-owned fixture directory.
		if err != nil {
			t.Fatal(err)
		}
		var fixture parityCommandFixture
		if err := json.Unmarshal(raw, &fixture); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if fixture.Kind != "command" {
			continue
		}
		ran++
		t.Run(fixture.ID, func(t *testing.T) {
			if fixture.Command == nil || fixture.Command.RequestType != "Settings" {
				t.Fatal("command fixture is not a Settings command")
			}
			target := schema.Target{OS: fixture.Target.OS, OSVersion: fixture.Target.OSVersion, Channel: fixture.Target.Channel, Enrollment: fixture.Target.Enrollment,
				Scope: fixture.Target.Scope, Platform: fixture.Target.Platform, ModelFamily: fixture.Target.ModelFamily, SupervisionKnown: fixture.Target.SupervisionKnown,
				Supervised: fixture.Target.Supervised, ADE: fixture.Target.ADE}
			if err := schema.ValidateTarget(target); err != nil {
				t.Fatalf("fixture target is invalid: %v", err)
			}
			var rights int64
			for _, right := range fixture.Command.AccessRights {
				bit, ok := schema.AppleAccessRightBits[right]
				if !ok {
					t.Fatalf("unknown access right %q", right)
				}
				rights |= bit
			}
			// policyEligible reports only a boolean, so a refusal has no reason to compare.
			eligible := policyEligible(target, rights)
			if fixture.Expect == "refuse" {
				refused++
				if eligible || fixture.Error != "not eligible" {
					t.Fatalf("policyEligible = %v, want a refusal recorded as %q (got %q)", eligible, "not eligible", fixture.Error)
				}
				return
			}
			if !eligible {
				t.Fatal("policyEligible refused the fixture")
			}
		})
	}
	if ran == 0 || refused == 0 {
		t.Fatalf("command fixtures ran=%d refused=%d; expected an accepted fixture and negative controls", ran, refused)
	}
}
