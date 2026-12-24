package updateenforcement

import "testing"

func payload(version, deadline string) []byte {
	return []byte(`{"TargetOSVersion":"` + version + `","TargetLocalDateTime":"` + deadline + `"}`)
}

func TestCheckVerdicts(t *testing.T) {
	prior := payload("27.1", "2026-12-01T18:00:00")
	for _, test := range []struct {
		name        string
		prior, next []byte
		want        Verdict
	}{
		{"later deadline same target", prior, payload("27.1", "2026-12-01T18:00:01"), Extended},
		{"equivalent version spelling", prior, payload("27.1.0", "2026-12-05T00:00:00"), Extended},
		{"same value", prior, payload("27.1", "2026-12-01T18:00:00"), Allowed},
		{"earlier deadline", prior, payload("27.1", "2026-11-30T18:00:00"), Allowed},
		{"different target is a retarget", prior, payload("27.2", "2027-01-05T00:00:00"), Allowed},
		{"older target is a retarget", prior, payload("27.0.1", "2027-01-05T00:00:00"), Allowed},
		{"unreadable next", prior, []byte(`{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-11-01T18:00:00"}`), Unverifiable},
		{"unreadable prior", []byte(`{"TargetOSVersion":"27.1"}`), payload("27.1", "2026-11-01T18:00:00"), Unverifiable},
		{"both unreadable", []byte(`[]`), []byte(`{}`), Unverifiable},
	} {
		if got := CheckPayloads(test.prior, test.next); got != test.want {
			t.Fatalf("%s: got %v want %v", test.name, got, test.want)
		}
	}
}

func TestParseFollowsThePinnedSchemaFormats(t *testing.T) {
	for _, valid := range []string{"20A242", "20A242a", "23D771330a", "21U6594"} {
		if _, err := Parse([]byte(`{"TargetOSVersion":"27.1","TargetBuildVersion":"` + valid + `","TargetLocalDateTime":"2026-12-01T18:00:00"}`)); err != nil {
			t.Fatalf("Apple build %s refused: %v", valid, err)
		}
	}
	got, err := Parse([]byte(`{"TargetOSVersion":"27.0.1","TargetBuildVersion":"26A434","TargetLocalDateTime":"2026-12-01T18:00:00","DetailsURL":"https://example.test/x"}`))
	if err != nil || got.TargetOSVersion != "27.0.1" || got.TargetBuildVersion == nil || *got.TargetBuildVersion != "26A434" || got.TargetLocalDateTime != "2026-12-01T18:00:00" {
		t.Fatalf("valid enforcement misread: %+v %v", got, err)
	}
	for name, raw := range map[string]string{
		"suffixed version":   `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"leading zero":       `{"TargetOSVersion":"027.1","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"offset deadline":    `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00Z"}`,
		"fractional second":  `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00.5"}`,
		"impossible date":    `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-02-30T18:00:00"}`,
		"numeric deadline":   `{"TargetOSVersion":"27.1","TargetLocalDateTime":20261201}`,
		"numeric build":      `{"TargetOSVersion":"27.1","TargetBuildVersion":26,"TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"empty build":        `{"TargetOSVersion":"27.1","TargetBuildVersion":"","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"lowercase build":    `{"TargetOSVersion":"27.1","TargetBuildVersion":"25b100","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"spaced build":       `{"TargetOSVersion":"27.1","TargetBuildVersion":"25B100 ","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"two suffix letters": `{"TargetOSVersion":"27.1","TargetBuildVersion":"25B100ab","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"missing version":    `{"TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"trailing document":  `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00"} {}`,
	} {
		if value, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("%s accepted: %+v", name, value)
		}
	}
}

func TestSameTargetIsVersionAndBuild(t *testing.T) {
	build := func(version, deadline, b string) []byte {
		return []byte(`{"TargetOSVersion":"` + version + `","TargetBuildVersion":"` + b + `","TargetLocalDateTime":"` + deadline + `"}`)
	}
	base := payload("27.1", "2026-12-01T18:00:00")
	for _, test := range []struct {
		name     string
		a, b     []byte
		competes bool
	}{
		{"same version, no builds", base, payload("27.1", "2026-11-01T18:00:00"), true},
		{"equivalent version spelling", base, payload("27.1.0", "2026-11-01T18:00:00"), true},
		{"different version", base, payload("27.2", "2026-11-01T18:00:00"), false},
		{"version alone beside version with build", base, build("27.1", "2026-11-01T18:00:00", "25B100"), false},
		{"same version and build", build("27.1", "2026-12-01T18:00:00", "25B100"), build("27.1.0", "2026-11-01T18:00:00", "25B100"), true},
		{"same version, different builds", build("27.1", "2026-12-01T18:00:00", "25B100"), build("27.1", "2026-11-01T18:00:00", "25B200"), false},
		{"unreadable side competes", []byte(`{"TargetOSVersion":"27.1 (a)"}`), payload("27.9", "2026-11-01T18:00:00"), true},
	} {
		got, unreadable := Competes(test.a, test.b)
		if got != test.competes {
			t.Fatalf("%s: Competes=%v want %v", test.name, got, test.competes)
		}
		left, lok := TargetKey(test.a)
		right, rok := TargetKey(test.b)
		if lok && rok && (left == right) != test.competes {
			t.Fatalf("%s: TargetKey %q/%q disagrees with Competes", test.name, left, right)
		}
		if (!lok || !rok) != unreadable {
			t.Fatalf("%s: unreadable=%v disagrees with TargetKey", test.name, unreadable)
		}
	}
	// A replacement is compared by OS version only, so that adding, changing,
	// emptying or dropping a build never launders a later deadline.
	for name, pair := range map[string][2][]byte{
		"build added":   {base, build("27.1", "2026-12-20T18:00:00", "25B100")},
		"build dropped": {build("27.1", "2026-12-01T18:00:00", "25B100"), payload("27.1", "2026-12-20T18:00:00")},
		"build changed": {build("27.1", "2026-12-01T18:00:00", "25B100"), build("27.1.0", "2026-12-20T18:00:00", "25B200")},
	} {
		if CheckPayloads(pair[0], pair[1]) != Extended {
			t.Fatalf("%s with a later deadline must be an extension", name)
		}
	}
	if CheckPayloads(base, build("27.2", "2027-01-20T18:00:00", "25C100")) != Allowed {
		t.Fatal("a different OS version is a retarget")
	}
	if CheckPayloads(build("27.1", "2026-12-01T18:00:00", "25B100"), build("27.1", "2026-12-20T18:00:00", "25B100")) != Extended {
		t.Fatal("a later deadline for the same version and build is an extension")
	}
}
