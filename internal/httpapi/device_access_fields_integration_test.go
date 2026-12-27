package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAccessGroupDeviceRoutes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	actor, credentials := seedReadScopeSession(ctx, t, h, authz.Operator)
	owner, _ := seedReadScopeSession(ctx, t, h, authz.Owner)
	device := seedReadScopeDevice(ctx, t, h, owner.UserID, "Access fields", time.Now().UTC())
	outside := seedReadScopeDevice(ctx, t, h, owner.UserID, "Outside access group", time.Now().UTC())
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device)
	const origin = "https://console.example.test"
	limits := devicemeta.Limits{DetailImportRows: 10, PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, CustodianLabelUTF8Bytes: 100, NoteBodyUTF8Bytes: 100}
	service, err := devicemeta.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "access-fields", Ready: fleetHTTPReady{}, BrowserSessions: sessions, BrowserOrigin: origin, DeviceGroupScopes: sessions,
		DeviceMetadata: &DeviceMetadataRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: origin, Limits: limits},
		DeviceDetails:  &DeviceDetailsRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: origin, ResponseBytes: limits.ResponseBytes, AttachmentBytes: limits.ResponseBytes},
	})
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/devices/" + device
	const tags = "/api/v1/device-tags"
	post := func(path, body string, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, origin+path, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if path != tags {
			r.Header.Set("Idempotency-Key", uuid.NewString())
		}
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		if response.Code != want {
			t.Errorf("POST %s = %d, want %d: %s", path, response.Code, want, response.Body.String())
		}
	}
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"all":[{"predicate":{"fact":"department","op":"equals","value":"Office"}},{"predicate":{"fact":"operator.tags","op":"contains","value":"Team"}},{"predicate":{"fact":"custodian","op":"equals","value":"Desk"}},{"predicate":{"fact":"notes","op":"equals","value":"Office"}},{"predicate":{"fact":"assigned_directory_title","op":"equals","value":"Staff"}}]}`)
	post(base+"/details", `{"assetTag":null,"department":null,"location":"Leeds"}`, http.StatusOK)
	post("/api/v1/devices/"+outside+"/details", `{"assetTag":null,"department":null,"location":"Leeds"}`, http.StatusNotFound)
	post(base+"/details", `{"assetTag":null,"department":"Office","location":"Leeds"}`, http.StatusForbidden)
	post(base+"/custodians", `{"label":"Desk"}`, http.StatusForbidden)
	post(base+"/notes", `{"body":"Office"}`, http.StatusForbidden)
	post(base+"/directory", `{"action":"shared"}`, http.StatusForbidden)
	post(tags, `{"deviceIds":["`+device+`"],"add":["Team"],"remove":[]}`, http.StatusForbidden)
}
