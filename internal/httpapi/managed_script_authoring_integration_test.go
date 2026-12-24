package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
)

func TestManagedScriptAuthoring(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	mount := func(session auth.Session) http.Handler {
		router := chi.NewRouter()
		if err := MountManagedScriptRoutes(router, &ManagedScriptRoutesConfig{
			Sessions: fixedBaselineSessions{session: session}, Service: managedscript.NewService(pool), ExpectedOrigin: endpointTestOrigin, RequestBytes: managedscript.RequestBytes(),
		}); err != nil {
			t.Fatal(err)
		}
		return router
	}
	owner := mount(seedAPITokenBrowserSession(ctx, t, h, authz.Owner))
	operator := mount(seedAPITokenBrowserSession(ctx, t, h, authz.Operator))
	authorSession := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	author := mount(authorSession)
	request := func(handler http.Handler, path string, body any, want int) managedscript.Script {
		t.Helper()
		method, raw := http.MethodGet, ""
		if body != nil {
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			method, raw = http.MethodPost, string(encoded)
		}
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, ownerScriptRequest(method, path, raw))
		if resp.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, resp.Code, want)
		}
		var script managedscript.Script
		if want < 300 {
			if err := json.Unmarshal(resp.Body.Bytes(), &script); err != nil {
				t.Fatal(err)
			}
		}
		return script
	}
	const library = "/api/v1/scripts"
	draft := managedscript.Draft{Interpreter: "zsh", ExecutionContext: "root", Body: "# catalogue fixture", Parameters: []managedscript.Parameter{}, TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096}
	create := managedscript.CreateInput{Name: "Catalogue fixture", Draft: draft}
	created := request(owner, library, create, http.StatusCreated)
	if created.ExecutionContext != draft.ExecutionContext || created.LatestRevision != 1 {
		t.Fatal("wrong initial context or revision")
	}
	create.Name = "Denied fixture"
	request(operator, library, create, http.StatusForbidden)
	history := managedscript.CreateInput{Name: "Historical fixture", Draft: draft}
	history.Interpreter = "bash"
	history.Parameters = []managedscript.Parameter{{Name: "PARAM_TARGET", Value: "sample"}}
	original := request(owner, library, history, http.StatusCreated)
	path := library + "/" + original.ID
	revisions := path + "/revisions"
	request(operator, revisions, draft, http.StatusForbidden)
	for _, target := range []string{"coordinator-root", "daemon-non-root", "daemon", ""} {
		bad := draft
		bad.ExecutionContext = target
		request(owner, revisions, bad, http.StatusBadRequest)
	}
	bad := draft
	bad.Body = "\ufeff# fixture"
	request(owner, revisions, bad, http.StatusBadRequest)
	bad = draft
	bad.Parameters = []managedscript.Parameter{{Name: "TARGET", Value: "sample"}}
	request(owner, revisions, bad, http.StatusBadRequest)
	draft.Parameters = history.Parameters
	draft.Body = "# catalogue revision"
	request(author, revisions, draft, http.StatusCreated)
	saved := request(owner, path, nil, http.StatusOK)
	if saved.LatestRevision != 2 || saved.ExecutionContext != draft.ExecutionContext || len(saved.Revisions) != 2 {
		t.Fatal("missing immutable revision")
	}
	current, old := saved.Revisions[0], saved.Revisions[1]
	if current.Revision != 2 || current.Interpreter != draft.Interpreter || current.Body != draft.Body || len(current.Parameters) != 1 || current.Parameters[0] != history.Parameters[0] || old.Revision != 1 || old.Interpreter != history.Interpreter || old.Body != history.Body || len(old.Parameters) != 1 || old.Parameters[0] != history.Parameters[0] {
		t.Fatal("wrong saved content or historical revision changed")
	}
	var auditAuthor, auditSession string
	if err := pool.QueryRow(ctx, `SELECT actor_user_id::text, data->>'sessionId'
		FROM audit_events
		WHERE event_type='managed-script.revision-created' AND subject_id=$1 AND data->'revision'=to_jsonb($2::bigint)`,
		original.ID, current.Revision).Scan(&auditAuthor, &auditSession); err != nil {
		t.Fatalf("read audit attribution for saved revision: %v", err)
	}
	if auditAuthor != authorSession.UserID || auditSession != authorSession.ID {
		t.Fatal("saved revision audit did not identify the revising Owner and their browser session")
	}
	for id, want := range map[string]int{created.ID: 1, original.ID: 2} {
		var count, distinct, leaks int
		if err := pool.QueryRow(ctx, `SELECT count(*), count(DISTINCT data->>'revision'), count(*) FILTER (WHERE data::text LIKE '%catalogue%' OR data::text LIKE '%sample%') FROM audit_events WHERE event_type='managed-script.revision-created' AND subject_id=$1`, id).Scan(&count, &distinct, &leaks); err != nil {
			t.Fatal(err)
		}
		if count != want || distinct != want || leaks != 0 {
			t.Fatalf("audit rows=%d distinct revisions=%d leaks=%d", count, distinct, leaks)
		}
	}
}
