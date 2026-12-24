package declarative

// BMC-0383: the declaration fixtures under internal/mdm/schema/testdata/parity run through the
// declaration save validator itself, validateSave (save.go), after the same decode the engine does.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

const parityFixtureGlob = "../schema/testdata/parity/*.json"

type parityDeclarationFixture struct {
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
	Declaration *struct {
		Class   string          `json:"class"`
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	} `json:"declaration"`
}

func TestParityDeclarationFixturesThroughValidateSave(t *testing.T) {
	t.Parallel()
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
		var fixture parityDeclarationFixture
		if err := json.Unmarshal(raw, &fixture); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if fixture.Kind != "declaration" {
			continue
		}
		ran++
		t.Run(fixture.ID, func(t *testing.T) {
			declaration := fixture.Declaration
			if declaration == nil || len(declaration.Payload) == 0 || string(declaration.Payload) == "null" {
				t.Fatal("declaration fixture has no payload")
			}
			target := schema.Target{OS: fixture.Target.OS, OSVersion: fixture.Target.OSVersion, Channel: fixture.Target.Channel, Enrollment: fixture.Target.Enrollment,
				Scope: fixture.Target.Scope, Platform: fixture.Target.Platform, ModelFamily: fixture.Target.ModelFamily, SupervisionKnown: fixture.Target.SupervisionKnown,
				Supervised: fixture.Target.Supervised, ADE: fixture.Target.ADE}
			if err := schema.ValidateTarget(target); err != nil {
				t.Fatalf("fixture target is invalid: %v", err)
			}
			// The save path decodes the stored JSON object, runs validateSave, and checks the raw
			// numbers of the payload as stored.
			payload, err := decodeDeclarationPayload(declaration.Payload)
			if err != nil {
				t.Fatal(err)
			}
			err = validateSave(declaration.Class, declaration.Type, "com.example.parity."+fixture.ID, payload, target, false)
			if err == nil {
				err = schema.ValidateProductivityRawNumbers(declaration.Type, declaration.Payload)
			}
			if fixture.Expect == "refuse" {
				refused++
				if err == nil || err.Error() != fixture.Error {
					t.Fatalf("error = %v, want exactly %q", err, fixture.Error)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateSave refused the fixture: %v", err)
			}
		})
	}
	if ran == 0 || refused == 0 {
		t.Fatalf("declaration fixtures ran=%d refused=%d; expected accepted fixtures and a negative control", ran, refused)
	}
}
