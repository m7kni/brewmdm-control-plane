package fleetclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOwnershipConflictFrozenResponse(t *testing.T) {
	valid := `{"error":"code-owned","resourceKey":"engineering","sourceRevision":"0123456789abcdef0123456789abcdef01234567"}`
	for _, raw := range []string{valid, strings.Replace(valid, `"resourceKey":"engineering"`, `"resourceKey":"fixture-token" ,"resourceKey":"engineering"`, 1), strings.Replace(valid, `"resourceKey"`, `"ResourceKey"`, 1), strings.Replace(valid, `"engineering"`, `"engineering\u202e"`, 1), strings.TrimSuffix(valid, "}") + `,"message":"fixture-token"}`, valid + valid} {
		t.Run(raw, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(409)
				_, _ = w.Write([]byte(raw))
			}))
			defer server.Close()
			client, err := New(server.URL, "fixture-token", server.Client().Transport)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Plan(context.Background(), fixture(t))
			var failure APIError
			if !errors.As(err, &failure) {
				t.Fatalf("missing structured failure: %v", err)
			}
			output, e := json.Marshal(failure)
			if e != nil {
				t.Fatal(e)
			}
			if raw == valid {
				if failure.Code != "code-owned" || failure.ResourceKey != "engineering" || failure.SourceRevision != revision {
					t.Fatalf("lost ownership metadata: %v", err)
				}
				if !strings.Contains(string(output), `"resourceKey":"engineering"`) || !strings.Contains(err.Error(), `resource-key="engineering"`) {
					t.Fatal("missing JSON/human conflict output")
				}
			} else if failure.Code != "request-refused" || failure.ResourceKey != "" || failure.SourceRevision != "" || strings.Contains(string(output), "fixture-token") {
				t.Fatalf("unsafe reflected error: %s %v", output, err)
			}
		})
	}
	synthetic := APIError{Code: "code-owned", ResourceKey: "name\u202e\x1b\n", SourceRevision: "rev\x00"}
	raw, err := json.Marshal(synthetic)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) || strings.ContainsAny(string(raw), "\u202e\x1b\x00\n") {
		t.Fatal("unsafe machine output")
	}
}
