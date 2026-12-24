package schema_test

import (
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The audit timeline, its event filter and the window export show only the
// names in audit.KnownFoundationEventNames, so a name the database admits and
// that list lacks is stored but never shown. The test lives here because a
// change that touches only the schema runs this package before it merges.
func TestAuditEventVocabularyMatchesTheDatabase(t *testing.T) {
	h := startEmptyParallel(t)
	fingerprinttest.Apply(t.Context(), t, h, currentSchemaCached(t))

	admitted := auditEventTypeNames(t.Context(), t, h)
	shown := audit.KnownFoundationEventNames()
	for _, name := range admitted {
		if !slices.Contains(shown, name) {
			t.Errorf("%s is stored but never shown: add it to audit.KnownFoundationEventNames", name)
		}
	}
	for _, name := range shown {
		if !slices.Contains(admitted, name) {
			t.Errorf("%s is offered as a filter but the database refuses it", name)
		}
	}
	t.Logf("admitted event names=%d shown=%d", len(admitted), len(shown))
}
