package observation

import "testing"

func TestCompareListedWithSharedShortVersion(t *testing.T) {
	limits := limitsForTest()
	known := []Release{{Short: "2.1", Build: "200"}, {Short: "2.1", Build: "201"}, {Short: "3.0", Build: "300"}}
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

	partial := []Release{{Short: "2.1", Build: "200"}, {Short: "", Build: "201"}, {Short: "3.0", Build: "300"}}
	for _, test := range []struct {
		name, listed, target string
		want                 int
	}{
		{"unresolved build prevents unique match on 2.1 against 200", "2.1", "200", 2},
		{"unresolved build prevents unique match on 2.1 against 201", "2.1", "201", MayBeOlder},
		{"unresolved older build prevents verified match on 3.0 against 300", "3.0", "300", MayBeOlder},
		{"unlisted older short version stays incomparable with unresolved build", "2.0", "200", 2},
	} {
		version, err := listedBuild("com.example.tool", test.listed, partial)
		if err != nil {
			t.Fatal(err)
		}
		if got := CompareListed(version, test.target, SharedBuilds(version, partial), limits, CompareVersions); got != test.want {
			t.Errorf("%s: %q against %s = %d, want %d", test.name, version, test.target, got, test.want)
		}
	}
	if got, err := listedBuild("com.example.tool", "2.1", Proven(partial, "200")); err != nil || got != "200" {
		t.Errorf("with build 200 proven alongside unresolved build = %q, %v", got, err)
	}
	if got, err := listedBuild("com.example.tool", "3.0", Proven(partial, "200")); err != nil || got != "3.0"+buildUnseen {
		t.Errorf("with build 200 proven, unrelated short version 3.0 = %q, %v", got, err)
	}
	if got, err := listedBuild("com.example.tool", "2.1", Proven(partial, "201")); err != nil || got != "2.1"+buildUnseen {
		t.Errorf("with unresolved build 201 proven, short version 2.1 = %q, %v", got, err)
	}
}
