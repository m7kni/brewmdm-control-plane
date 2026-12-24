package httpapi

import (
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
)

func TestAttributePublicationRejectsLossyUnicode(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	inventory := customattribute.NewService(f.h.ApplicationPool())
	calls := 0
	stub := ownerCustomAttributeServiceStub{create: func(previous uint64, definitions []customattribute.Definition) (customattribute.Definitions, error) {
		calls++
		return inventory.Create(t.Context(), f.owner, previous, definitions)
	}}
	publish := func(text string) int {
		body := `{"expectedRevision":0,"definitions":[{"definitionId":"33333333-3333-4333-8333-333333333333","name":"Cycle count","valueType":"integer","script":{"runAs":"root","interpreter":"zsh","body":"echo 17 # ` + text + `"}}]}`
		return publishCustomAttributes(t, stub, body).Code
	}
	for name, text := range map[string]string{"invalid UTF-8": "\xff", "high surrogate": `\ud800`, "low surrogate": `\udfff`} {
		if code := publish(text); code != http.StatusBadRequest || calls != 0 {
			t.Errorf("%s: status %d, publication calls %d; want 400 before publication", name, code, calls)
		}
	}
	if code := publish(`\ufffd\ud83d\ude80`); code != http.StatusCreated {
		t.Fatalf("valid Unicode publication status %d, want 201", code)
	}
	stored, _, err := inventory.List(t.Context(), f.owner)
	if err != nil || stored.Revision != 1 || len(stored.Definitions) != 1 || stored.Definitions[0].Script == nil || stored.Definitions[0].Script.RunAs != "root" || stored.Definitions[0].Script.Body != "echo 17 # \ufffd\U0001f680" {
		t.Fatalf("first revision did not preserve valid Unicode: %v", err)
	}
}

func TestAttributePolicyRefusesIncompatiblePublication(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	inventory := customattribute.NewService(f.h.ApplicationPool())
	definition := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{Interpreter: "zsh", Body: "\ufeffecho 17"}}
	if _, err := inventory.Create(t.Context(), f.owner, 0, []customattribute.Definition{definition}); !errors.Is(err, customattribute.ErrInvalidInput) {
		t.Fatalf("leading BOM publication: got %v, want invalid input", err)
	}
	definition.Script.Body = "echo 17 # \ufeff"
	noncanonical := definition
	noncanonical.DefinitionID = "ABCDEFAB-0000-4000-8000-000000000001"
	if _, err := inventory.Create(t.Context(), f.owner, 0, []customattribute.Definition{noncanonical}); !errors.Is(err, customattribute.ErrInvalidInput) {
		t.Fatalf("noncanonical script definition: got %v, want invalid input", err)
	}
	published, err := inventory.Create(t.Context(), f.owner, 0, []customattribute.Definition{definition})
	if err != nil || published.Revision != 1 || len(published.Definitions) != 1 || published.Definitions[0].Script == nil || published.Definitions[0].Script.Body != definition.Script.Body {
		t.Fatalf("valid body after rejected publication did not round-trip: %v", err)
	}
}
