package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
)

//go:embed library-assignment-limits.v1.json
var libraryAssignmentLimitsJSON []byte

// LibraryAssignmentLimits bounds group assignment on Library items (Apps and
// Books assets and saved checks). They are the only source of these numbers.
type LibraryAssignmentLimits struct {
	// Every bound is an int the loader has range-checked below 2^31, so callers
	// convert nothing.
	// RequestBytes caps the body of one assignment edit.
	RequestBytes int `json:"requestBytes"`
	// GroupsPerAsset is the most groups one Apps and Books asset can carry.
	GroupsPerAsset int `json:"groupsPerAsset"`
	// AdamIDBytes and PricingParamBytes bound the two parts of an asset key.
	AdamIDBytes       int `json:"adamIdBytes"`
	PricingParamBytes int `json:"pricingParamBytes"`
	// AssignmentRows bounds every active asset-to-group row together; an edit
	// that would pass it is refused so the assignment read can return all of them.
	AssignmentRows int `json:"assignmentRows"`
	// CountedAssets bounds the assets the assignment read counts ledger rows for.
	CountedAssets int `json:"countedAssets"`
	// SavedCheckGroups is the most groups one saved check can carry.
	SavedCheckGroups int `json:"savedCheckGroups"`
	// RemovalTargets is the most app removals one request or assignment edit
	// makes, counting each app on each device, in its one transaction.
	RemovalTargets int `json:"removalTargets"`
}

type libraryAssignmentLimitsDocument struct {
	FormatVersion int `json:"formatVersion"`
	LibraryAssignmentLimits
}

func LibraryAssignmentLimitsV1() (LibraryAssignmentLimits, error) {
	return parseLibraryAssignmentLimits(libraryAssignmentLimitsJSON)
}

func parseLibraryAssignmentLimits(raw []byte) (LibraryAssignmentLimits, error) {
	invalid := errors.New("invalid library assignment limits")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document libraryAssignmentLimitsDocument
	if decoder.Decode(&document) != nil {
		return LibraryAssignmentLimits{}, invalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return LibraryAssignmentLimits{}, invalid
	}
	out := document.LibraryAssignmentLimits
	for _, value := range []int{out.RequestBytes, out.GroupsPerAsset, out.AdamIDBytes, out.PricingParamBytes, out.AssignmentRows, out.CountedAssets, out.SavedCheckGroups, out.RemovalTargets} {
		if value == 0 || value >= math.MaxInt32 {
			return LibraryAssignmentLimits{}, invalid
		}
	}
	// One asset's groups must fit the installation-wide row bound, and a body of
	// the most groups (a 36 byte id, quotes and a comma) must fit the request.
	if document.FormatVersion != 1 || out.GroupsPerAsset > out.AssignmentRows ||
		out.GroupsPerAsset*39+512 > out.RequestBytes || out.SavedCheckGroups*39+64 > out.RequestBytes {
		return LibraryAssignmentLimits{}, invalid
	}
	return out, nil
}
