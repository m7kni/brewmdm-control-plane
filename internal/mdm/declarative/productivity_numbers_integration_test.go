package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Exercise the actual Save, persisted JSONB read and reassignment boundaries:
// validating a rounded map while storing the original numeric token is unsafe.
func TestProductivityRawNumbersSaveAndReassignment(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx := context.Background()
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	service := newOperatorFixtureService(f)
	for i, c := range []struct {
		kind, field, token string
		valid              bool
	}{
		{"screensharing.host.settings", "MaximumVirtualDisplays", "2.0000000000000001", false},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "1.0000000000000001", false},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "-0.0000000000000001", false},
		{"screensharing.host.settings", "PortBase", "65535.000000000000001", false},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "1e999999999", false},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "1e-999999999", false},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "1e-" + strings.Repeat("9", 10000), false},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "0", true},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "2", true},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "1.0000000000000000", true},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "20000e-4", true},
		{"screensharing.host.settings", "MaximumVirtualDisplays", "0.02000e+2", true},
		{"screensharing.host.settings", "PortBase", "655350e-1", true},
		{"screensharing.host.settings", "PortBase", "1.024e3", true},
		// No arbitrary browser-safe integer or exponent bound on unbounded fields.
		{"content-cache.settings", "CacheLimit", "9007199254740993", true},
		{"content-cache.settings", "CacheLimit", "1e100", true},
	} {
		name := c.kind + "/" + c.field + "/case-" + strconv.Itoa(i)
		t.Run(name, func(t *testing.T) {
			payload := []byte(`{"` + c.field + `":` + c.token + `}`)
			input := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration." + c.kind, Identifier: "com.example.raw-number-" + strconv.Itoa(i), Payload: payload, EnrolmentIDs: []string{f.enrolmentA.String()}}
			before := operatorEffects(t, f)
			result, err := service.Save(ctx, f.session, input, "privacy-raw-number-save-"+strconv.Itoa(i))
			if !c.valid {
				if !errors.Is(err, ErrOperatorInvalidRequest) {
					t.Errorf("invalid numeric token was not refused: %v", err)
				}
				requireOperatorEffectsUnchanged(t, f, before)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var receipt struct {
				DeclarationID string `json:"declarationId"`
			}
			if json.Unmarshal(result.Body, &receipt) != nil || receipt.DeclarationID == "" {
				t.Fatal("save receipt")
			}
			document, err := service.ReadProductivityDocument(ctx, f.session, receipt.DeclarationID)
			if err != nil {
				t.Fatal(err)
			}
			var persisted map[string]json.RawMessage
			if err := json.Unmarshal(document.Payload, &persisted); err != nil {
				t.Fatal(err)
			}
			// Independent exact arithmetic on these bounded valid fixtures only; the
			// production validator must never construct 10^an_untrusted_exponent.
			expected, ok := new(big.Rat).SetString(c.token)
			if !ok {
				t.Fatal("fixture number")
			}
			actual, ok := new(big.Rat).SetString(string(persisted[c.field]))
			if !ok || actual.Cmp(expected) != 0 {
				t.Fatal("persisted number rounded")
			}
			if _, err := service.Assign(ctx, f.session, receipt.DeclarationID, f.enrolmentB.String(), "privacy-raw-number-assign-"+strconv.Itoa(i)); err != nil {
				t.Fatal(err)
			}
			if c.field == "MaximumVirtualDisplays" && c.token == "2" {
				input.DeclarationID = receipt.DeclarationID
				input.Payload = []byte(`{"MaximumVirtualDisplays":2.0000000000000001}`)
				before := operatorEffects(t, f)
				if _, err := service.Save(ctx, f.session, input, "privacy-raw-number-revise"); !errors.Is(err, ErrOperatorInvalidRequest) {
					t.Errorf("fractional revision accepted: %v", err)
				}
				requireOperatorEffectsUnchanged(t, f, before)
			}
		})
	}
	for i, token := range []string{"2.0000000000000001", "1.0000000000000001"} {
		t.Run("legacy-reassignment-"+strconv.Itoa(i), func(t *testing.T) {
			// A revision accepted by the old rounded validator may already exist.
			// Seed the exact legacy bytes, then require ordinary Assign to refuse it.
			id, revision := uuid.New(), uuid.New()
			if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.screensharing.host.settings',$2)`, id, "com.example.legacy-raw-"+id.String()); err != nil {
				t.Fatal(err)
			}
			if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, revision, id, `{"MaximumVirtualDisplays":`+token+`}`); err != nil {
				t.Fatal(err)
			}
			if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, revision, id); err != nil {
				t.Fatal(err)
			}
			if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), id, f.enrolmentA); err != nil {
				t.Fatal(err)
			}
			before := operatorEffects(t, f)
			if _, err := service.Assign(ctx, f.session, id.String(), f.enrolmentB.String(), "privacy-legacy-assign-"+id.String()); !errors.Is(err, ErrOperatorInvalidRequest) {
				t.Errorf("legacy fractional integer reassignment=%v", err)
			}
			requireOperatorEffectsUnchanged(t, f, before)
			if i == 0 {
				if _, err := service.Enable(ctx, f.session, f.enrolmentA.String(), "privacy-legacy-enable"); !errors.Is(err, ErrOperatorInvalidRequest) {
					t.Errorf("legacy fractional integer enable=%v", err)
				}
				requireOperatorEffectsUnchanged(t, f, before)
			}
		})
	}
}
