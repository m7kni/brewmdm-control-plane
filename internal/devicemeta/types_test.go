package devicemeta

import (
	"errors"
	"testing"
)

func TestNormalizeNoteCreateInputRejectsBodyBeyondInjectedLimit(t *testing.T) {
	_, err := normalizeNoteCreateInput(NoteCreateInput{Body: "four"}, Limits{NoteBodyUTF8Bytes: 3})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("normalizeNoteCreateInput() error = %v, want ErrInvalidInput", err)
	}
}

func TestNormalizeCustodianInputRejectsNULAndDoesNotTrimIntoAuthority(t *testing.T) {
	_, err := normalizeCustodianInput(CustodianInput{Label: "a\x00b"}, Limits{CustodianLabelUTF8Bytes: 10})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("normalizeCustodianInput() error = %v, want ErrInvalidInput", err)
	}
}

func TestNoteViewNeverExposesRedactedBody(t *testing.T) {
	view := noteView(noteRecord{ID: "4c3ca0a6-a6ca-4017-8d4f-5ff53424bb48", Body: "private", Redacted: true})
	if view.Body != nil {
		t.Fatalf("noteView().Body = %q, want nil for redacted note", *view.Body)
	}
}
