package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

func TestDirectoryAssignmentReadsUseMountedRoutesAndStoredRole(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	auditor, credentials := seedReadScopeSession(ctx, t, h, authz.Auditor)
	person, identityID, _ := seedOwnerEnrollmentOIDCSession(ctx, t, h, string(authz.Operator))
	deviceID := uuid.NewString()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix)
		VALUES($1,'Directory Fixture Mac','test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, deviceID, person.UserID)
	exec(`INSERT INTO device_directory_assignments(id,device_id,kind,provider,subject_id,source,verified,started_at)
		SELECT $1,$2,'user',issuer,subject,'manual',false,clock_timestamp() FROM oidc_identities WHERE id=$3`, uuid.NewString(), deviceID, identityID)

	const origin = "https://console.example.test"
	limits := devicemeta.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, CustodianLabelUTF8Bytes: 100, NoteBodyUTF8Bytes: 100}
	service, err := devicemeta.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "assigned-user-reads", Ready: fleetHTTPReady{}, BrowserSessions: sessions, BrowserOrigin: origin,
		DeviceMetadata: &DeviceMetadataRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: origin, Limits: limits},
	})
	if err != nil {
		t.Fatal(err)
	}

	read := func(method, path string, status int, result any) {
		t.Helper()
		var body string
		if method == http.MethodPost {
			body = `{}`
		}
		request := httptest.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-Role", string(authz.Owner))
		if method == http.MethodPost {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
		}
		addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != status {
			t.Fatalf("%s %s: status = %d, want %d: %s", method, path, response.Code, status, response.Body.String())
		}
		if result != nil {
			if err := json.Unmarshal(response.Body.Bytes(), result); err != nil {
				t.Fatal(err)
			}
		}
	}

	const search = "/api/v1/directory-users/search"
	var people devicemeta.DirectoryUserPage
	read(http.MethodPost, search, http.StatusOK, &people)
	if len(people.Items) != 1 || people.Items[0].ID != identityID.String() {
		t.Fatalf("search = %#v, want the assigned identity", people)
	}
	personPath := "/api/v1/directory-users/" + people.Items[0].ID
	var devices devicemeta.DirectoryUserDevicePage
	read(http.MethodGet, personPath, http.StatusOK, &devices)
	if len(devices.Items) != 1 || devices.Items[0].DeviceID != deviceID || devices.Items[0].EndedAt != nil {
		t.Fatalf("devices = %#v, want the current assigned Mac", devices)
	}
	devicePath := "/api/v1/devices/" + devices.Items[0].DeviceID + "/custodians"
	var custodians devicemeta.CustodianPage
	read(http.MethodGet, devicePath, http.StatusOK, &custodians)
	assignment := custodians.Directory.Current
	if assignment == nil || assignment.DirectoryUserID == nil || *assignment.DirectoryUserID != people.Items[0].ID {
		t.Fatalf("device assignment = %#v, want a link back to the same directory identity", assignment)
	}

	// Keep the same session but give the auditor a role that can read the
	// fleet, not its metadata. Neither that access nor X-Role grants a link.
	fleetRole := uuid.New()
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
		VALUES($1,'Fixture Fleet Reader',1,$2,now(),$2,now())`, fleetRole, auditor.UserID)
	exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, fleetRole, authz.FleetRead)
	exec(`UPDATE access_assignments SET role='custom', custom_role_id=$2 WHERE user_id=$1`, auditor.UserID, fleetRole)
	read(http.MethodPost, search, http.StatusForbidden, nil)
	read(http.MethodGet, personPath, http.StatusForbidden, nil)
	read(http.MethodGet, devicePath, http.StatusForbidden, nil)
}
