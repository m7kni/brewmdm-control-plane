package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

func (service *metadataServiceStub) ListDirectoryUsers(_ context.Context, _ auth.Session, input devicemeta.PageInput) (devicemeta.DirectoryUserPage, error) {
	service.directoryUsersInput = &input
	return devicemeta.DirectoryUserPage{Items: []deviceassignment.DirectoryUser{}}, service.directoryErr
}

func (service *metadataServiceStub) ListDirectoryUserDevices(_ context.Context, _ auth.Session, id string, input devicemeta.PageInput) (devicemeta.DirectoryUserDevicePage, error) {
	service.directoryUserID, service.directoryUsersInput = id, &input
	return devicemeta.DirectoryUserDevicePage{Items: []deviceassignment.DirectoryUserDevice{}}, service.directoryErr
}

func TestDirectoryUserRoutes(t *testing.T) {
	t.Parallel()
	const person = "ef1c79cc-1c42-484a-9dc0-a63e133a2e32"
	const search = "/api/v1/directory-users/search"
	const read = "/api/v1/directory-users/" + person
	for _, test := range []struct {
		name, method, path, body string
		err                      error
		status                   int
		want                     *devicemeta.PageInput
	}{
		{name: "list everyone", method: http.MethodPost, path: search, body: `{}`, status: http.StatusOK, want: &devicemeta.PageInput{}},
		{name: "search", method: http.MethodPost, path: search, body: `{"search":"alice","cursor":"next"}`, status: http.StatusOK, want: &devicemeta.PageInput{Search: "alice", Cursor: "next"}},
		{name: "a name in the URL is refused", method: http.MethodPost, path: search + "?search=alice", body: `{}`, status: http.StatusBadRequest},
		{name: "an unknown field is refused", method: http.MethodPost, path: search, body: `{"subject":"x"}`, status: http.StatusBadRequest},
		{name: "a long search is refused", method: http.MethodPost, path: search, body: `{"search":"` + strings.Repeat("a", 201) + `"}`, status: http.StatusBadRequest},
		{name: "search without authority is 403", method: http.MethodPost, path: search, body: `{}`, err: devicemeta.ErrForbidden, status: http.StatusForbidden, want: &devicemeta.PageInput{}},
		{name: "read", method: http.MethodGet, path: read + "?cursor=next", status: http.StatusOK, want: &devicemeta.PageInput{Cursor: "next"}},
		{name: "read refuses a search", method: http.MethodGet, path: read + "?search=alice", status: http.StatusBadRequest},
		{name: "a malformed person is refused", method: http.MethodGet, path: "/api/v1/directory-users/alice", status: http.StatusBadRequest},
		{name: "an unknown person is 404", method: http.MethodGet, path: read, err: devicemeta.ErrNotFound, status: http.StatusNotFound, want: &devicemeta.PageInput{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stub := &metadataServiceStub{directoryErr: test.err}
			router := chi.NewRouter()
			if err := MountDeviceMetadataRoutes(router, DeviceMetadataRoutesConfig{
				Sessions: metadataSessionStub{}, Service: stub, ExpectedOrigin: "https://console.example.test",
				Limits: devicemeta.Limits{PageItems: 2, CursorUTF8Bytes: 200, ResponseBytes: 1000, CustodianLabelUTF8Bytes: 100, NoteBodyUTF8Bytes: 100},
			}); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			request.Header.Set("Origin", "https://console.example.test")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			if test.method == http.MethodPost {
				request.Header.Set("Content-Type", "application/json")
			}
			metadataCookies(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", response.Header().Get("Cache-Control"))
			}
			if test.want == nil {
				if stub.directoryUsersInput != nil {
					t.Fatalf("a refused request reached the service: %#v", *stub.directoryUsersInput)
				}
				return
			}
			if stub.directoryUsersInput == nil || *stub.directoryUsersInput != *test.want {
				t.Fatalf("service saw %#v, want %#v", stub.directoryUsersInput, *test.want)
			}
			if test.method == http.MethodGet && stub.directoryUserID != person {
				t.Fatalf("service saw person %q", stub.directoryUserID)
			}
		})
	}
}
