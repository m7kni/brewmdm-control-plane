package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestEndpointLogStorageSettings(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	repo := endpointlogstream.NewPostgresRepository(pool)
	service := endpointlogstream.New(repo, endpointlogstream.P1363Verifier{}, repo)
	router := agentLogRouterWith(t, NewAgentSessionAuthorizer(pool), service)
	sessions := &ownerWaveTwoSessionsStub{session: seedAPITokenBrowserSession(ctx, t, h, authz.Operator)}
	if err := MountRuntimeSettingsRoutes(router, RuntimeSettingsRoutesConfig{
		Sessions: sessions, Service: runtimesettings.NewStore(pool, runtimesettings.Shipped),
		Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	put := func(key, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPut, "/api/v1/settings/runtime/endpointLogStream."+key, strings.NewReader(body))
		addOwnerWaveTwoCredentials(r)
		r.Header.Set("Origin", "https://control.example.test")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: status %d, want %d: %s", key, w.Code, want, w.Body.String())
		}
		if want == http.StatusOK {
			var response struct {
				Setting runtimesettings.SettingView `json:"setting"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || !response.Setting.StrictOrder {
				t.Fatalf("missing strict pair metadata: %s", w.Body.String())
			}
		}
	}
	const device = "perDeviceStorageMiB"
	const instance = "perInstanceStorageMiB"
	put(device, `{"value":1,"expectedRevision":0}`, http.StatusForbidden)
	sessions.session = owner
	put(device, `{"value":0,"expectedRevision":0}`, http.StatusBadRequest)
	put(device, `{"value":1,"expectedRevision":0}`, http.StatusOK)
	put(device, `{"value":2,"expectedRevision":0}`, http.StatusConflict)
	put(instance, `{"value":2,"expectedRevision":0}`, http.StatusOK)
	put(device, `{"value":2,"expectedRevision":1}`, http.StatusBadRequest)
	put(device, `{"reset":true,"expectedRevision":1}`, http.StatusBadRequest)
	put("perDeviceRefusedReceipts", `{"value":2,"expectedRevision":0}`, http.StatusOK)
	put("perInstanceRefusedReceipts", `{"value":2,"expectedRevision":0}`, http.StatusBadRequest)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	token, id := seedAgentEndpointLogStreamDeviceWithKey(ctx, t, h, public.Bytes())
	if err := service.Configure(ctx, owner, endpointlogstream.Configuration{DeviceID: id, State: "enabled", RetentionClass: "diagnostic", ExpiresInSeconds: 3600}); err != nil {
		t.Fatal(err)
	}
	upload := func(want string) {
		t.Helper()
		raw := signedEndpointLogHTTPFixture(t, key, uuid.New(), []any{ownerLogHistoryRecord(time.Now().UTC(), "resolve", "invalid-response")}, false)
		raw = append(raw, bytes.Repeat([]byte{' '}, 600_000)...)
		r := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, raw)))
		r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Content-Encoding", "gzip")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		var receipt struct {
			Disposition string `json:"disposition"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt.Disposition != want {
			t.Fatalf("want %s, got %d: %s", want, w.Code, w.Body.String())
		}
	}
	upload("accepted")
	upload("refused")
	put(instance, `{"value":3,"expectedRevision":1}`, http.StatusOK)
	put(device, `{"value":2,"expectedRevision":1}`, http.StatusOK)
	upload("accepted")
	put(device, `{"value":1,"expectedRevision":2}`, http.StatusOK)
	upload("refused")
	put(instance, `{"reset":true,"expectedRevision":2}`, http.StatusOK)
	put(device, `{"reset":true,"expectedRevision":3}`, http.StatusOK)
	upload("accepted")
}
