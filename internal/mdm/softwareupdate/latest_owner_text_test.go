package softwareupdate

import (
	"errors"
	"fmt"
	"testing"
)

// A conflict is told to the owner with the reason it was, not as an intent
// change every time: the three reasons read differently and a bare conflict
// keeps its own text. Each is still an ErrLatestConflict for the routes.
func TestLatestFailureTextNamesTheConflict(t *testing.T) {
	texts := map[string]string{}
	for name, err := range map[string]error{
		"catalogue": errLatestCatalogueNotCurrent,
		"devices":   errLatestDevicesPartial,
		"intent":    errLatestIntentMoved,
		"bare":      ErrLatestConflict,
		"wrapped":   fmt.Errorf("context: %w", errLatestDevicesPartial),
	} {
		if !errors.Is(err, ErrLatestConflict) {
			t.Fatalf("%s is not a conflict", name)
		}
		texts[name] = latestFailureText(err)
	}
	if texts["catalogue"] != errLatestCatalogueNotCurrent.Error() || texts["devices"] != errLatestDevicesPartial.Error() || texts["intent"] != errLatestIntentMoved.Error() || texts["wrapped"] != texts["devices"] {
		t.Fatalf("texts = %v", texts)
	}
	if texts["bare"] == texts["intent"] || texts["catalogue"] == texts["devices"] || texts["catalogue"] == texts["intent"] || texts["devices"] == texts["intent"] {
		t.Fatalf("two reasons share a text: %v", texts)
	}
	for name, text := range texts {
		if text == "" {
			t.Fatalf("%s has no text", name)
		}
	}
}
