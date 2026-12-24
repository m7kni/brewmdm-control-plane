package fleetclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

const revision = "0123456789abcdef0123456789abcdef01234567"
const instance = "11111111-1111-4111-8111-111111111111"

func fixture(t *testing.T) fleetconfig.PlanRequest {
	t.Helper()
	resource := []byte(`{ "apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"engineering","desiredState":"present","spec":{"name":"Engineering","members":[]} }`)
	sum := sha256.Sum256(resource)
	root, _ := json.Marshal(fleetconfig.Fleet{APIVersion: fleetconfig.APIVersion, Kind: "Fleet", Instance: instance, SourceRevision: revision, Scope: fleetconfig.Scope{Mode: "complete"}, Resources: []fleetconfig.ResourceRef{{Path: "resources/static-groups/engineering.json", SHA256: hex.EncodeToString(sum[:])}}})
	return fleetconfig.PlanRequest{Root: fleetconfig.TransportFile{Path: "fleet.json", ContentBase64: base64.StdEncoding.EncodeToString(root)}, Files: []fleetconfig.TransportFile{{Path: "resources/static-groups/engineering.json", ContentBase64: base64.StdEncoding.EncodeToString(resource)}}}
}
func materialise(t *testing.T, request fleetconfig.PlanRequest) string {
	t.Helper()
	dir := t.TempDir()
	// macOS's temp prefix can contain a system symlink; the caller names its
	// physical path explicitly so production link refusal remains exercised.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range append([]fleetconfig.TransportFile{request.Root}, request.Files...) {
		name := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err = os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(f.ContentBase64)
		if err = os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
func TestExactTreeAndServerBoundary(t *testing.T) {
	ctx := context.Background()
	request := fixture(t)
	dir := materialise(t, request)
	got, bundle, err := ReadTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, request) {
		t.Fatal("read changed source bytes")
	}
	var observedApply []byte
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("missing exact auth/JSON headers")
		}
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(r.Body)
		switch r.URL.Path {
		case "/api/v1/fleet-config/plan":
			parsed, e := fleetconfig.DecodePlanRequest(raw.Bytes())
			if e != nil || !reflect.DeepEqual(parsed, request) {
				t.Error("upload differs from local exact bytes")
			}
			b, e := Validate(parsed)
			if e != nil {
				t.Error(e)
			}
			plan, e := (fleetconfig.Planner{}).PlanSnapshot(ctx, &fleetconfig.Snapshot{Instance: instance, Scope: b.Fleet.Scope, GeneratedAt: time.Now().UTC(), Resources: []fleetconfig.LiveResource{}}, b)
			if e != nil {
				t.Error(e)
			}
			_ = json.NewEncoder(w).Encode(plan)
			// A plan holds each resource before and after, so it can be larger
			// than one bundle. Trailing space stands in for the content.
			_, _ = w.Write(bytes.Repeat([]byte(" "), 24<<20))
		case "/api/v1/fleet-config/apply":
			calls++
			parsed, e := fleetconfig.DecodeApplyRequest(raw.Bytes())
			if e != nil {
				t.Error(e)
			}
			if !reflect.DeepEqual(parsed.Bundle, request) || parsed.BundleDigest != bundle.BundleDigest || r.Header.Get("Idempotency-Key") != "fixture-idempotency-key" {
				t.Error("apply did not preserve exact reviewed bytes/key")
			}
			if calls == 1 {
				observedApply = append([]byte(nil), raw.Bytes()...)
			} else if !bytes.Equal(observedApply, raw.Bytes()) {
				t.Error("replay request changed")
			}
			_ = json.NewEncoder(w).Encode(fleetconfig.ApplyReceipt{APIVersion: fleetconfig.APIVersion, Instance: instance, PlanDigest: parsed.PlanDigest, BundleDigest: parsed.BundleDigest, SourceRevision: parsed.SourceRevision, TokenScope: "fleet-config:apply"}) // #nosec G101 -- public scope identifier in a synthetic receipt, not a credential.
		default:
			t.Error("unexpected request")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	client, err := New(server.URL, "fixture-token", server.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := client.Plan(ctx, got)
	if err != nil {
		t.Fatal(err)
	}
	if planned.Plan.Entries[0].Action != "create" {
		t.Fatal("missing real planner diff")
	}
	tampered := planned
	tampered.Plan.Entries = append([]fleetconfig.PlanEntry(nil), planned.Plan.Entries...)
	tampered.Plan.Entries[0].After = []byte(`{"display":"concealed desired state"}`)
	if _, err = client.Apply(ctx, tampered, planned.Plan.PlanDigest, "fixture-idempotency-key"); err == nil || calls != 0 {
		t.Fatal("tampered review diff reached apply")
	}
	// Changes to the local directory after planning cannot affect apply.
	if err = os.WriteFile(filepath.Join(dir, "fleet.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Apply(ctx, planned, strings.Repeat("0", 64), "fixture-idempotency-key"); err == nil || calls != 0 {
		t.Fatal("wrong explicit plan digest reached server")
	}
	for range 2 {
		if _, err = client.Apply(ctx, planned, planned.Plan.PlanDigest, "fixture-idempotency-key"); err != nil {
			t.Fatal(err)
		}
	}
}
func TestTreeNegativeControls(t *testing.T) {
	for _, kind := range []string{"root-link", "file-link", "directory-link", "unlisted", "traversal", "duplicate-path", "unicode", "duplicate-json", "too-large"} {
		t.Run(kind, func(t *testing.T) {
			request := fixture(t)
			dir := materialise(t, request)
			file := filepath.Join(dir, "resources/static-groups/engineering.json")
			switch kind {
			case "root-link":
				if err := os.Rename(filepath.Join(dir, "fleet.json"), filepath.Join(dir, "root-copy")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("root-copy", filepath.Join(dir, "fleet.json")); err != nil {
					t.Fatal(err)
				}
			case "file-link":
				if err := os.Rename(file, filepath.Join(dir, "engineering-copy.json")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../engineering-copy.json", file); err != nil {
					t.Fatal(err)
				}
			case "directory-link":
				if err := os.Rename(filepath.Join(dir, "resources"), filepath.Join(dir, "elsewhere")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("elsewhere", filepath.Join(dir, "resources")); err != nil {
					t.Fatal(err)
				}
			case "unlisted":
				if err := os.WriteFile(file+".extra", []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "too-large":
				bounds, e := adminapi.FleetConfigLimitsV1()
				if e != nil {
					t.Fatal(e)
				}
				if err := os.WriteFile(file, bytes.Repeat([]byte("x"), int(bounds.ResourceBytes)+1), 0600); err != nil { // #nosec G115 -- validated limits are below MaxInt64 on the supported 64-bit platforms.
					t.Fatal(err)
				}
			default:
				root, _ := base64.StdEncoding.DecodeString(request.Root.ContentBase64)
				switch kind {
				case "traversal":
					root = bytes.ReplaceAll(root, []byte("resources/static-groups/engineering.json"), []byte("resources/static-groups/../engineering.json"))
				case "duplicate-path":
					var fleet fleetconfig.Fleet
					if err := json.Unmarshal(root, &fleet); err != nil {
						t.Fatal(err)
					}
					fleet.Resources = append(fleet.Resources, fleet.Resources[0])
					root, _ = json.Marshal(fleet)
				case "unicode":
					root = bytes.ReplaceAll(root, []byte(revision), []byte(revision+"\u202e"))
				case "duplicate-json":
					root = append([]byte(`{"kind":"Fleet",`), root[1:]...)
				}
				if err := os.WriteFile(filepath.Join(dir, "fleet.json"), root, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := ReadTree(dir); err == nil {
				t.Fatal("unsafe tree accepted")
			}
		})
	}
}
func TestSafeHumanAndErrorOutputAndNoRedirect(t *testing.T) {
	var out bytes.Buffer
	plan := fleetconfig.Plan{SourceRevision: "rev\n\x1b[31m", Entries: []fleetconfig.PlanEntry{{Key: "key\u202e", Before: []byte("\x00\x1b"), After: []byte("\n")}}}
	if err := HumanPlan(&out, plan); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out.String(), "\x1b\x00\u202e") {
		t.Fatal("unsafe output")
	}
	var redirected bool
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer receiver.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", receiver.URL)
		w.Header().Set("Retry-After", "23")
		w.WriteHeader(307)
		_, _ = w.Write([]byte(`{"error":"fixture-token","message":"fixture-token"}`))
	}))
	defer server.Close()
	client, err := New(server.URL, "fixture-token", server.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Plan(context.Background(), fixture(t))
	if err == nil || redirected || strings.Contains(err.Error(), "fixture-token") || !strings.Contains(err.Error(), `retry-after="23"`) {
		t.Fatalf("unsafe failure: %v redirect=%v", err, redirected)
	}
	for _, origin := range []string{"http://example.test", "https://user:pass@example.test", "https://example.test/path", "https://example.test?token=x"} {
		if _, err := New(origin, "fixture-token", nil); err == nil {
			t.Fatal("unsafe origin accepted")
		}
	}
}

func TestReviewedPlanRejectsTamperedDerivedRemovals(t *testing.T) {
	before := fleetconfig.Resource{APIVersion: fleetconfig.APIVersion, Kind: "Brewfile", Key: "tools", DesiredState: "present", Spec: json.RawMessage(`{"name":"Tools","entries":[{"kind":"brew","value":"git"}],"authoritative":false}`)}
	_, canonicalBefore, err := fleetconfig.CanonicalizeResource(before, fleetconfig.Limits{MaximumTargets: 100})
	if err != nil {
		t.Fatal(err)
	}
	after := before
	after.Spec = json.RawMessage(`{"name":"Tools","entries":[],"authoritative":false}`)
	raw, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	root, err := json.Marshal(fleetconfig.Fleet{APIVersion: fleetconfig.APIVersion, Kind: "Fleet", Instance: instance, SourceRevision: revision, Scope: fleetconfig.Scope{Mode: "complete"}, Resources: []fleetconfig.ResourceRef{{Path: "resources/brewfiles/tools.json", SHA256: hex.EncodeToString(sum[:])}}})
	if err != nil {
		t.Fatal(err)
	}
	request := fleetconfig.PlanRequest{Root: fleetconfig.TransportFile{Path: "fleet.json", ContentBase64: base64.StdEncoding.EncodeToString(root)}, Files: []fleetconfig.TransportFile{{Path: "resources/brewfiles/tools.json", ContentBase64: base64.StdEncoding.EncodeToString(raw)}}}
	bundle, err := Validate(request)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := (fleetconfig.Planner{}).PlanSnapshot(context.Background(), &fleetconfig.Snapshot{Instance: instance, Scope: bundle.Fleet.Scope, GeneratedAt: time.Now().UTC(), Resources: []fleetconfig.LiveResource{{Kind: "Brewfile", Key: "tools", Revision: 1, Canonical: canonicalBefore}}}, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Entries) != 1 || len(plan.Entries[0].RemovedEntries) != 1 {
		t.Fatal("production planner did not list actual removal")
	}
	reviewed := ReviewedPlan{Bundle: request, Plan: plan}
	if err := reviewed.Validate(); err != nil {
		t.Fatal(err)
	}
	// Only the displayed derived summary changes; bundle, before/after and the
	// original explicit plan digest remain exactly the server-produced values.
	reviewed.Plan.Entries[0].RemovedEntries = nil
	if err := reviewed.Validate(); err == nil {
		t.Fatal("saved plan accepted a concealed actual removal")
	}
}
