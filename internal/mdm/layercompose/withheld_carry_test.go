package layercompose

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

func TestCarriedRiskHasOneEntryPerCanonicalKey(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	old := now.Add(-time.Hour)
	source := layering.Source{SelectorKind: "group", AssignmentID: "a"}
	entry := layering.Selected{Key: "opaque/profile/com.example.carried", Source: source}
	previous := []WithheldChange{{Key: entry.Key, Kind: "membership-unverified", WithheldSince: old}}
	live := layering.Selected{Key: "opaque/profile/com.example.live", Source: layering.Source{SelectorKind: "group", AssignmentID: "b"}}
	got := withheldCarriedChanges([]layering.Selected{entry, entry, live}, previous, now, map[string]bool{"a": true})
	if len(got) != 1 || got[0].Key != entry.Key || !got[0].WithheldSince.Equal(old) {
		t.Fatalf("duplicated or reset carried risk: %+v", got)
	}
}
