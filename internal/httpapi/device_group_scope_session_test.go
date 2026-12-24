package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// The scope boundary reads the body of a bulk device action to learn which
// devices it names. A session that has ended is refused before that read, and a
// signed-in person limited to device groups is admitted and refused as before.
func TestDeviceGroupScopeChecksTheSessionBeforeTheBody(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	h := startQ1SchemaHarness(t)
	person, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	sessionToken := bytes.Repeat([]byte{0x71}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x72}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	// ended is a well-formed pair no session holds, as after sign-out.
	ended := bytes.Repeat([]byte{0x73}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	token, csrf := profileRemovalHTTPDigest("brewmdm.session-token/v1", sessionToken), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrfToken)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, person.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		valid   bool
		device  string
		read    bool
		refusal int // 0: passes the boundary to the handler
	}{
		"ended session, device in scope":     {device: scopedDevice, refusal: http.StatusUnauthorized},
		"ended session, device out of scope": {device: otherScopedDevice, refusal: http.StatusUnauthorized},
		"signed in, device in scope":         {valid: true, device: scopedDevice, read: true},
		"signed in, device out of scope":     {valid: true, device: otherScopedDevice, read: true, refusal: http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := oidcOnlyManifestConfig(t)
			config.BrowserSessions = auth.NewStore(h.ApplicationPool())
			// The session check reads its lifetimes from Settings, so that
			// cannot be a placeholder.
			config.RuntimeSettings = nil
			config.DeviceGroupScopes = &deviceGroupScopeFake{restricted: true, inScope: map[string]bool{scopedDevice: true}}
			router := composeFullManifestRouter(t, config)

			content := `{"deviceIds":["` + test.device + `"]}`
			body := &countedBody{Reader: strings.NewReader(content)}
			request := httptest.NewRequest(http.MethodPost, "https://manifest.example.test/api/v1/device-retirements", body)
			request.ContentLength = int64(len(content))
			for header, value := range map[string]string{
				"Content-Type": "application/json", "Idempotency-Key": "11111111-1111-4111-8111-111111111111",
				"Origin": "https://manifest.example.test", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors",
			} {
				request.Header.Set(header, value)
			}
			cookie := ended
			if test.valid {
				cookie = sessionToken
			}
			addBrowserSessionCredentials(request, cookie, csrfToken)
			response := httptest.NewRecorder()
			// Past the boundary the handler meets placeholders that panic.
			handled := func() (handled bool) {
				defer func() { handled = recover() != nil }()
				router.ServeHTTP(response, request)
				return false
			}()

			if read := body.reads > 0; read != test.read {
				t.Errorf("body read = %t, want %t", read, test.read)
			}
			refused := response.Code == http.StatusUnauthorized || response.Code == http.StatusForbidden
			switch {
			case test.refusal != 0 && (handled || response.Code != test.refusal):
				t.Errorf("status %d, reached a dependency %t, want refusal %d: %s", response.Code, handled, test.refusal, response.Body)
			case test.refusal == 0 && refused:
				t.Errorf("status %d, want the handler: %s", response.Code, response.Body)
			}
		})
	}
}
