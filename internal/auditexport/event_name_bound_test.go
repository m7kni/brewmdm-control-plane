package auditexport

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// The viewer can select every known event name, so the filter bound is the
// vocabulary itself: the whole vocabulary is admitted however large it grows,
// and one name more than the vocabulary is not.
func TestEventNameFilterBoundIsTheVocabulary(t *testing.T) {
	names := audit.KnownFoundationEventNames()
	if !validEventNames(names) || !(Scope{EventTypes: names}).valid() {
		t.Fatalf("the full vocabulary of %d names is not an admissible filter", len(names))
	}
	over := append(append([]string{}, names...), "one.more")
	if validEventNames(over) || (Scope{EventTypes: over}).valid() {
		t.Fatal("a filter longer than the vocabulary was admitted")
	}
}
