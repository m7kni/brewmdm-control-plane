package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
)

func TestMDMDestructiveOpenAPIDocumentsBoundedRefreshBeforeQueueing(t *testing.T) {
	t.Parallel()
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmDeclarationRouterReady{}, MDMDestructive: &MDMDestructiveRoutesConfig{
		ExpectedOrigin: ownerEnrollmentTestOrigin,
		Service:        destructive.NewService(nil, nil, nil),
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{}, auth.ErrSessionUnavailable
		}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var document struct {
		Paths map[string]struct {
			Post struct {
				Responses map[string]struct{ Description string }
			}
		}
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); response.Code != http.StatusOK || err != nil {
		t.Fatalf("OpenAPI status=%d decode err=%v", response.Code, err)
	}
	accepted := document.Paths[mdmDestructivePath].Post.Responses["202"].Description
	if !strings.Contains(accepted, "up to 60 seconds") || !strings.Contains(accepted, "never executed") {
		t.Fatalf("OpenAPI 202 does not describe the refresh wait and distinguish queueing from execution: %q", accepted)
	}
	if !strings.Contains(accepted, "otherwise eligible command can still queue") || !strings.Contains(accepted, "receipt does not report observation freshness") {
		t.Fatalf("OpenAPI 202 does not explain queueing without a fresh observation or the receipt's limits: %q", accepted)
	}
}
