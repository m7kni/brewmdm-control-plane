package groups

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

// A rule reads the details an operator sets or imports (#1576). A device with
// no value is unknown, so neither a predicate nor its negation selects it.
func TestDeviceDetailsAreGroupRuleFacts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	finance := seedGroupEndpoint(ctx, t, h, owner.UserID, "finance")
	design := seedGroupEndpoint(ctx, t, h, owner.UserID, "design")
	seedGroupEndpoint(ctx, t, h, owner.UserID, "unset")
	metadata, err := devicemeta.NewService(h.ApplicationPool(), devicemeta.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	set := func(device, tag, department, location, note string) string {
		t.Helper()
		if _, err := metadata.SetDetails(ctx, owner, device, uuid.NewString(), devicemeta.DetailsInput{AssetTag: &tag, Department: &department, Location: &location}); err != nil {
			t.Fatal(err)
		}
		receipt, err := metadata.CreateNote(ctx, owner, device, uuid.NewString(), devicemeta.NoteCreateInput{Body: note})
		if err != nil {
			t.Fatal(err)
		}
		return receipt.SubjectID
	}
	note := set(finance, "A-1", "Finance", "London", "Loan until spring")
	set(design, "A-2", "Design", "Leeds", "Permanent")
	service := newGroupService(h)
	preview := func(fact, op, value string) []string {
		t.Helper()
		result, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: Rule{Predicate: &Predicate{Fact: fact, Op: op, Value: value}}})
		if err != nil {
			t.Fatalf("preview %s %s: %v", fact, op, err)
		}
		return result.EndpointIDs
	}
	for _, test := range []struct {
		fact, op, value, want string
	}{
		{"asset_tag", "equals", "A-1", finance}, {"asset_tag", "not_equals", "A-1", design},
		{"department", "equals", "Design", design}, {"department", "not_equals", "Design", finance},
		{"location", "equals", "London", finance}, {"location", "not_equals", "London", design},
		{"notes", "contains", "LOAN", finance}, {"notes", "not_contains", "loan", design},
	} {
		if got := preview(test.fact, test.op, test.value); !slices.Equal(got, []string{test.want}) {
			t.Errorf("%s %s %q = %v, want only %s", test.fact, test.op, test.value, got, test.want)
		}
	}
	if _, err := metadata.RedactNote(ctx, owner, finance, note, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if got := preview("notes", "contains", "loan"); len(got) != 0 {
		t.Errorf("a redacted note still matches: %v", got)
	}
	if err := (func() error {
		_, err := Rule{Predicate: &Predicate{Fact: "notes", Op: "equals", Value: "x"}}.Match(CurrentFacts{})
		return err
	})(); !errors.Is(err, ErrInvalid) {
		t.Errorf("unsupported operator = %v, want invalid", err)
	}
}
