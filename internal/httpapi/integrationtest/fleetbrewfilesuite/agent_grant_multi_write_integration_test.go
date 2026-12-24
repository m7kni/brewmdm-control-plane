package fleetbrewfilesuite

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

// TestAgentGrantRequestsThatWriteSeveralRows covers requests that create or
// change more than one row. A credential use holds one resource effect, so each
// must link its primary resource once and succeed.
func TestAgentGrantRequestsThatWriteSeveralRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, err := endpointsecret.NewAESGCMCipher(agentParityDEK{key: key}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notices, err := notification.NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// #nosec G302 -- a directory needs its search bit; the store refuses group or world write.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	packages, err := pkgcatalogue.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packages.Close() })
	catalogue, err := pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := catalogue.EnableAdmission(packages, signer.Policy()); err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: agentParityOrigin, BrowserSessions: sessions,
		APITokens:             &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: agentParityOrigin},
		OwnerCustomAttributes: &httpapi.OwnerCustomAttributeRoutesConfig{Sessions: sessions, Service: customattribute.NewService(pool), ExpectedOrigin: agentParityOrigin},
		Notifications:         &httpapi.NotificationRoutesConfig{Sessions: sessions, Service: notices, ExpectedOrigin: agentParityOrigin},
		MDMPackageCatalogue:   &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: sessions, Service: catalogue, ExpectedOrigin: agentParityOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "multi write", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	send := func(path, contentType string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("Authorization", "Bearer "+grant.Secret)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	// linked requires the newest use of one route to name exactly want.
	linked := func(t *testing.T, route, want string) {
		t.Helper()
		var resource string
		if err := pool.QueryRow(ctx, `SELECT e.resource_id::text FROM api_agent_resource_effects e WHERE e.use_event_id=(SELECT id FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND request_operation=$2 ORDER BY occurred_at DESC, id DESC LIMIT 1)`, grant.Token.ID, route).Scan(&resource); err != nil || resource != want {
			t.Fatalf("%s linked %q (%v), want %s", route, resource, err, want)
		}
	}
	count := func(t *testing.T, query string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("package intake", func(t *testing.T) {
		raw, _, err := signer.Build(flatpkgtest.Default())
		if err != nil {
			t.Fatal(err)
		}
		inspected := send("/api/v1/mdm/package-catalogue/items/inspection", "application/octet-stream", raw)
		var preview pkgcatalogue.PackageInspection
		if inspected.Code != http.StatusOK || json.Unmarshal(inspected.Body.Bytes(), &preview) != nil {
			t.Fatalf("inspection = %d %s", inspected.Code, inspected.Body)
		}
		var body bytes.Buffer
		parts := multipart.NewWriter(&body)
		if err := parts.WriteField("metadata", `{"displayName":"Example Tool","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleVersion","packageSha256":"`+preview.PackageSHA256+`"}`); err != nil {
			t.Fatal(err)
		}
		part, err := parts.CreateFormFile("package", "example.pkg")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := parts.Close(); err != nil {
			t.Fatal(err)
		}
		const path = "/api/v1/mdm/package-catalogue/items/from-package"
		created := send(path, parts.FormDataContentType(), body.Bytes())
		var item, again pkgcatalogue.Item
		if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &item) != nil {
			t.Fatalf("from-package = %d %s, want 201", created.Code, created.Body)
		}
		linked(t, "POST "+path, item.ID)
		if n := count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE item_id=$1 AND revision_number=1`, item.ID); n != 1 {
			t.Fatalf("first revisions = %d, want 1", n)
		}
		replayed := send(path, parts.FormDataContentType(), body.Bytes())
		if replayed.Code != http.StatusOK || json.Unmarshal(replayed.Body.Bytes(), &again) != nil || again.ID != item.ID {
			t.Fatalf("replay = %d %s, want 200 for item %s", replayed.Code, replayed.Body, item.ID)
		}
	})

	t.Run("attribute import across devices", func(t *testing.T) {
		definition := uuid.NewString()
		if w := send("/api/v1/custom-attributes", "application/json", []byte(`{"expectedRevision":0,"definitions":[{"definitionId":"`+definition+`","name":"Asset tag","valueType":"string","adminSet":true}]}`)); w.Code != http.StatusCreated {
			t.Fatalf("publish definitions = %d %s", w.Code, w.Body)
		}
		devices := []string{"10000000-0000-4000-8000-000000000001", "20000000-0000-4000-8000-000000000002"}
		rows := []string{"subjectKind,deviceId,definitionId,operation,value"}
		for _, device := range devices {
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, device, "Mac "+device, owner.UserID); err != nil {
				t.Fatal(err)
			}
			rows = append(rows, "endpoint,"+device+","+definition+",set,tag")
		}
		body, err := json.Marshal(map[string]string{"csv": strings.Join(rows, "\n")})
		if err != nil {
			t.Fatal(err)
		}
		const path = "/api/v1/custom-attributes/values/import"
		if w := send(path, "application/json", body); w.Code != http.StatusNoContent {
			t.Fatalf("import = %d %s, want 204", w.Code, w.Body)
		}
		linked(t, "POST "+path, devices[0])
		if n := count(t, `SELECT count(*) FROM custom_attribute_admin_values WHERE definition_id=$1`, definition); n != 2 {
			t.Fatalf("values = %d, want 2", n)
		}
		// The audit events still name every device under the same use.
		if n := count(t, `SELECT count(DISTINCT a.subject_id) FROM api_agent_domain_events d JOIN audit_events a ON a.id=d.event_id JOIN api_token_audit_events u ON u.id=d.use_event_id WHERE u.request_operation=$1 AND a.subject_id::text=ANY($2)`, "POST "+path, devices); n != 2 {
			t.Fatalf("devices named by the use's audit events = %d, want 2", n)
		}
	})

	t.Run("subscription batch", func(t *testing.T) {
		created := send("/api/v1/notifications/sinks", "application/json", []byte(`{"kind":"webhook","destinationSource":"sealed","host":"","url":"https://hooks.example.test/agent","signingKey":"fixture-signing-key","recipient":""}`))
		var sink struct{ ID string }
		if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &sink) != nil {
			t.Fatalf("create sink = %d %s", created.Code, created.Body)
		}
		const path = "/api/v1/notifications/subscriptions/batch"
		if w := send(path, "application/json", []byte(`{"sinkId":"`+sink.ID+`","eventTypes":["`+string(notification.OperationFailed)+`","`+string(notification.OperationCompleted)+`"]}`)); w.Code != http.StatusCreated {
			t.Fatalf("batch subscribe = %d %s, want 201", w.Code, w.Body)
		}
		linked(t, "POST "+path, sink.ID)
		if n := count(t, `SELECT count(*) FROM notification_subscriptions WHERE sink_id=$1`, sink.ID); n != 2 {
			t.Fatalf("subscriptions = %d, want 2", n)
		}
	})
}
