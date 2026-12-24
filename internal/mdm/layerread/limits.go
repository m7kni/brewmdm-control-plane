package layerread

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
)

// group-overlap-limits.v1.json is the only source of the group overlap read's
// bounds; the OpenAPI document reads the same values.
//
//go:embed group-overlap-limits.v1.json
var groupOverlapLimitsJSON []byte

// GroupOverlapLimits bounds one group overlap read.
type GroupOverlapLimits struct {
	// Groups bounds the included and the excluded group lists separately.
	Groups int `json:"groups"`
	// Members is the most members whose assigned payloads one read compares;
	// the read says how many exist.
	Members int `json:"members"`
	// Bodies and BodyBytes bound the distinct payload bodies one read parses.
	// Members past either bound are left uncompared, and the read says so.
	Bodies    int   `json:"bodies"`
	BodyBytes int64 `json:"bodyBytes"`
}

var errGroupOverlapLimits = errors.New("invalid group overlap limits")

// GroupOverlapLimitsV1 decodes the embedded limits document strictly.
func GroupOverlapLimitsV1() (GroupOverlapLimits, error) {
	return parseGroupOverlapLimits(groupOverlapLimitsJSON)
}

func parseGroupOverlapLimits(raw []byte) (GroupOverlapLimits, error) {
	var document struct {
		FormatVersion int `json:"formatVersion"`
		GroupOverlapLimits
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return GroupOverlapLimits{}, errGroupOverlapLimits
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return GroupOverlapLimits{}, errGroupOverlapLimits
	}
	out := document.GroupOverlapLimits
	for _, value := range []int64{int64(out.Groups), int64(out.Members), int64(out.Bodies), out.BodyBytes} {
		if value <= 0 || value >= math.MaxInt32 {
			return GroupOverlapLimits{}, errGroupOverlapLimits
		}
	}
	if document.FormatVersion != 1 {
		return GroupOverlapLimits{}, errGroupOverlapLimits
	}
	return out, nil
}

// groupOverlapLimits is the decoded embedded document. A malformed file is a
// build defect, refused at package initialisation rather than defaulted.
var groupOverlapLimits = func() GroupOverlapLimits {
	out, err := GroupOverlapLimitsV1()
	if err != nil {
		panic(err)
	}
	return out
}()
