package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// The Apple Business integration is composed only when configured, needs a
// publisher, and its maintenance tick logs fixed messages with a closed class:
// never the custody path, the key or any upstream text. The custody used here
// is absent and then expired, so no request can leave the process.
func TestMDMMaintenanceAppleBusinessIsOffByDefaultAndLogsOnlyAClass(t *testing.T) {
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	publisher := &countingPublisher{}
	dir := t.TempDir()
	path := filepath.Join(dir, "custody-version-marker.json")
	process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}, AppleBusinessCustodyDir: dir}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	off, err := newAppleBusinessRuntime(ctx, process, runtimesettings.Static{}, pool, publisher, discard, nil)
	if err != nil || off != nil {
		t.Fatalf("composed while disconnected: %v", err)
	}
	settings := runtimesettings.Static{runtimesettings.AppleBusinessBinding.Key(): "server-1@custody-version-marker"}
	if _, err := newAppleBusinessRuntime(ctx, process, settings, pool, nil, discard, nil); err == nil {
		t.Fatal("composed without a notification publisher")
	}
	var logs bytes.Buffer
	business, err := newAppleBusinessRuntime(ctx, process, settings, pool, publisher, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), nil)
	if err != nil || business == nil {
		t.Fatalf("not composed when configured: %v", err)
	}
	business.runPass(ctx)
	if !strings.Contains(logs.String(), "error.type=custody-unavailable") || !strings.Contains(logs.String(), "error.type=credential-unavailable") {
		t.Fatalf("absent custody was not logged by class: %s", logs.String())
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	raw, _ := json.Marshal(map[string]any{"version": "custody-version-marker", "clientId": "BUSINESSAPI.client-marker", "keyId": "key-id-marker", "privateKeyPem": keyPEM, "expiresAt": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	business.runPass(ctx)
	if len(publisher.events) != 1 || !strings.HasPrefix(publisher.events[0], "mdm.credential.expiring:") {
		t.Fatalf("an expired key did not alarm once: %v", publisher.events)
	}
	if !strings.Contains(logs.String(), "error.type=credential-expired") {
		t.Fatalf("the sync did not stop on the expired key: %s", logs.String())
	}
	for _, secret := range []string{path, "apple-business-custody-marker", "custody-version-marker", "BUSINESSAPI.client-marker", "key-id-marker", "PRIVATE KEY"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("maintenance logs carry custody detail")
		}
	}
}
