package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// Only the node holding the maintenance lease syncs. Every node, including one
// started afterwards, must report the outcome that node recorded.
func TestAppleBusinessReadinessIsTheSameOnEveryNode(t *testing.T) {
	ctx := t.Context()
	pool := startLedgerSchemaHarness(t).ApplicationPool()
	process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}, AppleBusinessCustodyDir: t.TempDir()}
	settings := runtimesettings.Static{runtimesettings.AppleBusinessBinding.Key(): "server-1@v1"}
	writeBusinessKey(t, process.AppleBusinessCustodyDir, "v1", "v1", "fixture-client")
	fixture := businessFixtureTransport(func(request *http.Request) (*http.Response, error) {
		response := httptest.NewRecorder()
		response.Header().Set("Content-Type", "application/json")
		if request.Method == http.MethodPost {
			_, _ = response.WriteString(`{"access_token":"synthetic.bearer","token_type":"Bearer","scope":"business.api","expires_in":3600}`)
		} else {
			_, _ = response.WriteString(`{"data":[]}`)
		}
		return response.Result(), nil
	})
	start := func() *appleBusinessRuntime {
		t.Helper()
		node, err := newAppleBusinessRuntime(ctx, process, settings, pool, &countingPublisher{}, slog.New(slog.NewTextHandler(io.Discard, nil)), fixture)
		if err != nil || node == nil {
			t.Fatalf("Apple Business composition: %v", err)
		}
		return node
	}
	row := func(ctx context.Context, node *appleBusinessRuntime) runtimesettings.FeatureStatus {
		return appleBusinessFeatureStatus(ctx, process, settings, node)
	}
	syncing, other := start(), start()
	if got := row(ctx, other); !strings.Contains(got.Detail, "Waiting") {
		t.Fatalf("row before any sync = %+v", got)
	}
	syncing.runPass(ctx)
	for name, node := range map[string]*appleBusinessRuntime{"syncing": syncing, "other": other, "restarted": start()} {
		if got := row(ctx, node); got.State != runtimesettings.FeatureOn {
			t.Fatalf("%s node row after a successful sync = %+v", name, got)
		}
	}
	if err := os.Remove(filepath.Join(process.AppleBusinessCustodyDir, "v1.json")); err != nil {
		t.Fatal(err)
	}
	syncing.runPass(ctx)
	for name, node := range map[string]*appleBusinessRuntime{"syncing": syncing, "other": other} {
		if got := row(ctx, node); got.State != runtimesettings.FeatureUnknown || !strings.Contains(got.Detail, "tries again every hour") {
			t.Fatalf("%s node row after a failed sync = %+v", name, got)
		}
	}
}
