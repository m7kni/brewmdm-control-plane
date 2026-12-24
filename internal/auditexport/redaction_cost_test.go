package auditexport

import "testing"

func TestRepeatedKeyClassificationDoesNotAllocate(t *testing.T) {
	// Every event of one type carries the same keys, so a key is classified
	// once per record it appears in.
	for _, key := range []string{"maxPINAgeInMinutes", "access_token", "actorDisplayName"} {
		want := SensitiveMember(key, KindNumber)
		var got bool
		if allocs := testing.AllocsPerRun(100, func() { got = SensitiveMember(key, KindNumber) }); allocs != 0 {
			t.Errorf("%s: %v allocations to classify a key again, want 0", key, allocs)
		}
		if got != want {
			t.Errorf("%s: repeated classification = %v, first = %v", key, got, want)
		}
	}
}
