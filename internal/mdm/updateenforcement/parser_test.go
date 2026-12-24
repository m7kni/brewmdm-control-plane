package updateenforcement

import (
	"reflect"
	"testing"
)

// A cohort operation reads the same payloads once per device, pass and helper.
// The operation memo must decode each distinct payload once and answer exactly
// as an uncached parse does, errors included.
func TestParserDecodesEachDistinctPayloadOnceWithUncachedAnswers(t *testing.T) {
	build := `{"TargetOSVersion":"27.1","TargetBuildVersion":"25B5a","TargetLocalDateTime":"2026-12-02T18:00:00"}`
	distinct := [][]byte{
		payload("27.1", "2026-12-01T18:00:00"),
		payload("27.1", "2026-12-03T18:00:00"),
		payload("27.2", "2027-01-01T09:00:00"),
		[]byte(build),
		[]byte(`{"TargetOSVersion":"27.01","TargetLocalDateTime":"2026-12-01T18:00:00"}`), // invalid version
		[]byte(`not json`),
	}
	// Ten enrolments share the same before and after bodies, as one cohort does.
	var before, after State
	for i := 0; i < 10; i++ {
		id := "00000000-0000-4000-8000-00000000000" + string(rune('0'+i))
		before.Policies = append(before.Policies, Policy{EnrolmentID: id, Source: "cohort/a", Payload: distinct[0]}, Policy{EnrolmentID: id, Source: "cohort/b", Payload: distinct[2]})
		after.Policies = append(after.Policies, Policy{EnrolmentID: id, Source: "cohort/a", Payload: distinct[1]}, Policy{EnrolmentID: id, Source: "cohort/b", Payload: distinct[2]}, Policy{EnrolmentID: id, Source: "cohort/c", Payload: distinct[3]})
	}
	operation := func(p *Parser) (any, int) {
		calls := 0
		saved := decodeEnforcement
		decodeEnforcement = func(raw []byte) (Enforcement, error) { calls++; return saved(raw) }
		defer func() { decodeEnforcement = saved }()
		var out []any
		for pass := 0; pass < 2; pass++ {
			plan, err := p.Compare(before, after)
			out = append(out, plan, err)
			for _, raw := range distinct {
				value, err := p.Parse(raw)
				key, ok := p.TargetKey(raw)
				competes, unreadable := p.Competes(raw, distinct[0])
				out = append(out, value, err, key, ok, competes, unreadable)
			}
		}
		return out, calls
	}
	uncached, uncachedCalls := operation(nil)
	memoised, memoisedCalls := operation(NewParser())
	if !reflect.DeepEqual(memoised, uncached) {
		t.Fatalf("memoised answers differ from uncached Parse:\nmemo=%#v\nbase=%#v", memoised, uncached)
	}
	if memoisedCalls != len(distinct) {
		t.Fatalf("memoised operation decoded %d times, want once per distinct payload (%d); uncached decoded %d", memoisedCalls, len(distinct), uncachedCalls)
	}
	if uncachedCalls <= memoisedCalls {
		t.Fatalf("fixture does not repeat payloads: uncached %d, memoised %d", uncachedCalls, memoisedCalls)
	}
	t.Logf("uncached decodes=%d memoised decodes=%d distinct=%d", uncachedCalls, memoisedCalls, len(distinct))
}

// A caller mutating its build pointer must not change another caller's answer.
func TestParserResultsDoNotShareTheBuildPointer(t *testing.T) {
	p := NewParser()
	raw := []byte(`{"TargetOSVersion":"27.1","TargetBuildVersion":"25B5a","TargetLocalDateTime":"2026-12-02T18:00:00"}`)
	first, err := p.Parse(raw)
	if err != nil || first.TargetBuildVersion == nil {
		t.Fatal(err)
	}
	*first.TargetBuildVersion = "changed"
	second, err := p.Parse(raw)
	if err != nil || second.TargetBuildVersion == nil || *second.TargetBuildVersion != "25B5a" {
		t.Fatalf("second parse saw a shared build pointer: %v %v", second.TargetBuildVersion, err)
	}
}
