package fleetconfig

import (
	"strings"
	"testing"
)

func TestSoftwareAssignmentDocuments(t *testing.T) {
	digest := strings.Repeat("a", 64)
	limits := Limits{MaximumTargets: 10}
	document := func(kind, spec string) (Resource, error) {
		resource, _, err := CanonicalizeResource(Resource{APIVersion: APIVersion, Kind: kind, Key: "fixture", DesiredState: "present", Spec: []byte(spec)}, limits)
		return resource, err
	}
	const pkg = `"groupKey":"office","installerIdentifier":"com.example.editor"`
	const app = `"groupKey":"office","adamId":"1234567890","pricingParam":"STDQ"`
	for _, test := range []struct {
		name, kind, spec string
		valid            bool
	}{
		{"fixed", gitPackageAssignment, pkg + `,"versionPolicy":"fixed","contentDigest":"` + digest + `"`, true},
		{"fixed without a digest", gitPackageAssignment, pkg + `,"versionPolicy":"fixed"`, false},
		{"follow approved", gitPackageAssignment, pkg + `,"versionPolicy":"follow-approved","mode":"update-only","deadlineDays":7`, true},
		{"follow approved with a digest", gitPackageAssignment, pkg + `,"versionPolicy":"follow-approved","contentDigest":"` + digest + `"`, false},
		{"unknown mode", gitPackageAssignment, pkg + `,"versionPolicy":"follow-approved","mode":"removed"`, false},
		{"negative delay", gitPackageAssignment, pkg + `,"versionPolicy":"follow-approved","releaseDelayDays":-1`, false},
		{"unknown field", gitPackageAssignment, pkg + `,"versionPolicy":"follow-approved","packageUrl":"https://example.test"`, false},
		{"app", gitAppStoreAssignment, app, true},
		{"app with an unknown mode", gitAppStoreAssignment, app + `,"installMode":"removed"`, false},
		{"app that asks for licences", gitAppStoreAssignment, app + `,"allocateDeviceLicences":true`, false},
	} {
		if _, err := document(test.kind, "{"+test.spec+"}"); (err == nil) != test.valid {
			t.Errorf("%s: err=%v, want valid=%t", test.name, err, test.valid)
		}
	}
	// A default written out is the same document as one left out.
	short, err := document(gitAppStoreAssignment, "{"+app+"}")
	if err != nil {
		t.Fatal(err)
	}
	long, err := document(gitAppStoreAssignment, "{"+app+`,"installMode":"required","removeOnUnassign":false}`)
	if err != nil || string(short.Spec) != string(long.Spec) {
		t.Fatalf("%s and %s differ: %v", short.Spec, long.Spec, err)
	}

	first, second := short, short
	first.Key, second.Key = "first", "second"
	if err := validateGitAssignmentSlots(gitLayer{"first": {Resource: first}}); err != nil {
		t.Fatal(err)
	}
	if validateGitAssignmentSlots(gitLayer{"first": {Resource: first}, "second": {Resource: second}}) == nil {
		t.Fatal("two keys assigned one app to one group")
	}
}
