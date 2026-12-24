package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
)

// A signed document may not carry a script that starts with a byte order mark,
// so no route may save, approve or run one, and each says what to change.
func TestScriptsRefuseALeadingByteOrderMark(t *testing.T) {
	h := startAPITokenHarness(t)
	sessions := fixedBaselineSessions{session: seedAPITokenBrowserSession(t.Context(), t, h, authz.Owner)}
	router := chi.NewRouter()
	if err := MountManagedScriptRoutes(router, &ManagedScriptRoutesConfig{
		Sessions: sessions, Service: managedscript.NewService(h.ApplicationPool()), ExpectedOrigin: endpointTestOrigin, RequestBytes: managedscript.RequestBytes(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountOwnerCustomAttributeRoutes(router, OwnerCustomAttributeRoutesConfig{
		Sessions: sessions, Service: customattribute.NewService(h.ApplicationPool()), ExpectedOrigin: endpointTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	send := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, ownerScriptRequest(method, path, string(raw)))
		return response
	}
	refused := func(what, method, path string, body any) {
		t.Helper()
		response := send(method, path, body)
		var failure struct{ Cause, Parameter string }
		if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil || response.Code != http.StatusBadRequest || failure.Parameter != "body" ||
			failure.Cause != "The script starts with a byte order mark (U+FEFF). Remove it, then save the script again." {
			t.Errorf("%s = %d %s, want a refusal that names the byte order mark", what, response.Code, response.Body)
		}
	}

	const library, mark = "/api/v1/scripts", "\xef\xbb\xbf"
	for context, approved := range map[string]int64{managedscript.ContextRoot: 2, managedscript.ContextSignedInUser: 2} {
		// The mark is refused only at the start.
		draft := managedscript.Draft{Interpreter: "zsh", ExecutionContext: context, Body: "echo '" + mark + "'", Parameters: []managedscript.Parameter{}, TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096}
		response := send(http.MethodPost, library, managedscript.CreateInput{Name: "Fixture " + context, Draft: draft})
		var script managedscript.Script
		if err := json.Unmarshal(response.Body.Bytes(), &script); err != nil || response.Code != http.StatusCreated {
			t.Fatalf("%s: create = %d %s: %v", context, response.Code, response.Body, err)
		}
		path := library + "/" + script.ID
		marked := draft
		marked.Body = mark + "echo fixture"
		refused(context+" create", http.MethodPost, library, managedscript.CreateInput{Name: "Marked " + context, Draft: marked})
		refused(context+" revision", http.MethodPost, path+"/revisions", marked)

		// A revision that an earlier server stored. On a server that saves the
		// mark, the request above took revision 2.
		tx, err := h.MigrationPool().Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{
			`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
				SELECT script_id,2,interpreter,execution_context,chr(65279)||body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,now() FROM managed_script_revisions WHERE script_id=$1 AND revision=1
				ON CONFLICT DO NOTHING`,
			`UPDATE managed_scripts SET latest_revision=2 WHERE id=$1`,
		} {
			if _, err := tx.Exec(t.Context(), statement, script.ID); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		refused(context+" approval", http.MethodPut, path+"/assignments", map[string]any{"assignments": []managedscript.AssignmentInput{{GroupID: uuid.NewString(), Frequency: managedscript.FrequencyOnce, ApprovedRevision: approved}}})
		refused(context+" run now", http.MethodPost, path+"/runs", map[string]any{"deviceIds": []string{uuid.NewString()}, "approvedRevision": approved})
	}
	refused("attribute script", http.MethodPost, "/api/v1/custom-attributes", map[string]any{"expectedRevision": 0, "definitions": []customattribute.Definition{
		{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{Interpreter: "zsh", Body: mark + "echo 17"}},
	}})
}
