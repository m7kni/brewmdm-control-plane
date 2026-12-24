package fleetbrewfilesuite

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

type sourceAuditFailure struct{}

func (sourceAuditFailure) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("fixture audit failure")
}

func TestSavedBrewfileSourceEditHTTPRefusalsAndSuspension(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	credentials := removalBrowserCredentials(f)
	mount := func(appender audit.Appender) http.Handler {
		t.Helper()
		router := chi.NewRouter()
		if err := httpapi.MountBrewfileRoutes(router, &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: brewfile.NewService(f.h.ApplicationPool(), f.policy, appender), ExpectedOrigin: endpointTestOrigin}); err != nil {
			t.Fatal(err)
		}
		return router
	}
	router := mount(audit.NewPostgresAppender())
	save := func(router http.Handler, id string, revision int64, source string) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"name":"Source edit","source":%q,"authoritative":false,"expectedConfigurationRevision":%d}`, source, revision)
		request := endpointSecretOwnerRequest(http.MethodPut, "/api/v1/brewfiles/"+id, body)
		request.Header.Del("Cookie")
		request.Header.Del("Idempotency-Key")
		addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	created, err := brewfile.NewService(f.h.ApplicationPool(), f.policy).Create(f.ctx, f.owner, brewfile.CreateInput{Name: "Source edit", Source: "brew \"git\"\n"})
	if err != nil {
		t.Fatal(err)
	}
	before := sourceEditWitness(f)
	failed := save(mount(sourceAuditFailure{}), created.ID, 1, "brew \"jq\"\n")
	if failed.Code < 500 || sourceEditWitness(f) != before {
		t.Fatalf("audit failure=%d leaked change/history", failed.Code)
	}
	invalid := save(router, created.ID, 1, "unsupported \"jq\"\n")
	if invalid.Code != 400 || sourceEditWitness(f) != before {
		t.Fatalf("invalid save=%d changed state", invalid.Code)
	}
	unsafe := save(router, created.ID, 9007199254740993, "brew \"jq\"\n")
	if unsafe.Code != 400 || sourceEditWitness(f) != before {
		t.Fatalf("unsafe revision=%d changed state", unsafe.Code)
	}
	// Real fleet apply makes a managed resource; browser refusal cannot manufacture
	// source custody or alter the accepted contribution/current signed policy.
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "managed-source", removalSpec("Managed source", "git")})
	response := f.post("apply", f.apply.Secret, "source-edit-managed-initial", applyBody(bundle, f.planOf(bundle)), nil)
	if response.Code != 200 {
		t.Fatalf("apply=%d %s", response.Code, response.Body.String())
	}
	var id string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='managed-source'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	before = sourceEditWitness(f)
	refused := save(router, id, 1, "brew \"jq\"\n")
	if refused.Code != 409 || sourceEditWitness(f) != before {
		t.Fatalf("managed refusal=%d %s", refused.Code, refused.Body.String())
	}
	if _, err := codeownership.NewService(f.h.ApplicationPool()).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: "brewfile", ResourceID: id, Reason: "fixture source revision"}); err != nil {
		t.Fatal(err)
	}
	policyBefore, deliveryBefore, contributionBefore := f.witness("policy_"), f.witness("brewfile_execution_history"), f.witness("brewfile_policy_contributions")
	saved := save(router, id, 1, "brew \"jq\"\n")
	if saved.Code != 200 {
		t.Fatalf("suspended save=%d %s", saved.Code, saved.Body.String())
	}
	if f.witness("policy_") != policyBefore || f.witness("brewfile_execution_history") != deliveryBefore || f.witness("brewfile_policy_contributions") != contributionBefore {
		t.Fatal("source revision changed published custody")
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	before = sourceEditWitness(f)
	lost := save(router, id, 2, "brew \"curl\"\n")
	if lost.Code != 401 && lost.Code != 403 {
		t.Fatalf("lost authority=%d", lost.Code)
	}
	if sourceEditWitness(f) != before {
		t.Fatal("lost-authority save changed state")
	}
}
