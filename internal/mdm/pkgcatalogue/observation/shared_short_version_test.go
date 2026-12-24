package observation

import "testing"

func TestCompareListedWithSharedShortVersion(t *testing.T) {
	limits := limitsForTest()
	known := []Release{{"2.1", "200"}, {"2.1", "201"}, {"3.0", "300"}}
	for _, test := range []struct {
		name, listed, target string
		want                 int
	}{
		{"the newer build is wanted", "2.1", "201", MayBeOlder},
		{"the older build is wanted", "2.1", "200", 2},
		{"every build is older", "2.1", "300", -1},
		{"every build is newer", "2.1", "100", 1},
		{"one build", "3.0", "300", 0},
		{"no known build", "2.2", "201", 2},
	} {
		version, err := listedBuild("com.example.tool", test.listed, known)
		if err != nil {
			t.Fatal(err)
		}
		if got := CompareListed(version, test.target, SharedBuilds(version, known), limits, CompareVersions); got != test.want {
			t.Errorf("%s: %q against %s = %d, want %d", test.name, version, test.target, got, test.want)
		}
	}
	if got, err := listedBuild("com.example.tool", "2.1", Proven(known, "200")); err != nil || got != "200" {
		t.Errorf("with build 200 proven = %q, %v", got, err)
	}
}
