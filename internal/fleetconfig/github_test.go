package fleetconfig

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGitGroupLayersAreClosedAndDeterministic(t *testing.T) {
	t.Parallel()
	const first = `{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"a","desiredState":"absent"}`
	const second = `{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"b","desiredState":"absent"}`
	limits := Limits{MaximumTargets: 1}
	for _, raw := range []string{"null", "{}", "[", `[` + first + `,` + first + `]`, `[` + strings.Replace(first, `"key":"a"`, `"key":"b","key":"a"`, 1) + `]`, `[` + strings.Replace(first, "absent", "present", 1) + `]`, `[` + strings.Replace(first, "DynamicGroup", "StaticGroup", 1) + `]`, `[` + strings.Replace(first, `"key"`, `"unexpected":true,"key"`, 1) + `]`} {
		if _, err := readGitFile([]byte(raw), "base/groups.json", gitDynamicGroup, limits); err == nil {
			t.Errorf("accepted invalid layer %s", raw)
		}
	}
	digest := func(raw string) string {
		layer, err := readGitFile([]byte(raw), "base/groups.json", gitDynamicGroup, limits)
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := layer.bundle("11111111-1111-4111-8111-111111111111", strings.Repeat("a", 40), limits, nil)
		if err != nil {
			t.Fatal(err)
		}
		if layer.intent("other").State != "unmanaged" || layer.intent("a").State != "absent" {
			t.Fatal("omission became deletion")
		}
		return bundle.BundleDigest
	}
	if digest(`[`+first+`,`+second+`]`) != digest(`[ `+second+`, `+first+`]`) {
		t.Fatal("resource order changed digest")
	}
}

type gitRefusal struct {
	status int
	reads  int
}

func (g *gitRefusal) RoundTrip(*http.Request) (*http.Response, error) {
	g.reads++
	return &http.Response{StatusCode: g.status, Header: http.Header{"Location": []string{"https://example.invalid"}}, Body: io.NopCloser(strings.NewReader("private upstream diagnostic"))}, nil
}
func TestGitReadRefusal(t *testing.T) {
	t.Parallel()
	for _, status := range []int{302, 403, 404, 429, 503} {
		transport := &gitRefusal{status: status}
		source := GitSource{Repository: "example/config", Ref: "main", Environment: "prod"}
		_, _, err := source.fetch(t.Context(), transport, Limits{MaximumTargets: 1})
		if err == nil || err.Error() != "unavailable" || transport.reads != 1 {
			t.Fatalf("status %d: %v, reads %d", status, err, transport.reads)
		}
	}
	for _, raw := range []string{`{"repository":"https://example.invalid","ref":"main","environment":"prod"}`, `{"repository":"example/config","ref":"../other","environment":"prod"}`, `{"repository":"example/config","ref":"main","environment":"prod","extra":false}`} {
		if _, ok := DecodeGitSource([]byte(raw)); ok {
			t.Errorf("accepted source %s", raw)
		}
	}
}
