package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
)

func TestOwnerCustomAttributeDeviceObservations(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startAPITokenHarness(t)
	owner, creds := seedReadScopeSession(ctx, t, h, authz.Owner)
	pool := h.ApplicationPool()
	service := customattribute.NewService(pool)
	def := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo 17", IntervalSeconds: 3600}}
	if _, err := service.Create(ctx, owner, 0, []customattribute.Definition{def}); err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	attempt := observed.Add(time.Minute)
	first := seedReadScopeDevice(ctx, t, h, owner.UserID, "First Mac", observed)
	other := seedReadScopeDevice(ctx, t, h, owner.UserID, "Other Mac", observed)
	record := func(device string, at time.Time, value any, failure string) {
		t.Helper()
		if err := service.ApplyScriptResult(ctx, device, customattribute.ScriptResult{DefinitionID: def.DefinitionID, ScriptRevision: 1, ValueType: "integer", StartedAt: at, Value: value, Failure: failure}); err != nil {
			t.Fatal(err)
		}
	}
	record(first, observed, float64(0), "")
	record(first, attempt, nil, "timed-out")
	record(other, observed, float64(42), "")
	router := chi.NewRouter()
	var registry routeAuthorityRegistry
	scope := &deviceGroupScopeFake{inScope: map[string]bool{first: true}}
	router.Use(routeAuthorityBoundary(router, &registry), deviceGroupScopeBoundary(scope))
	if err := MountOwnerCustomAttributeRoutes(router, OwnerCustomAttributeRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: readScopeOrigin}); err != nil {
		t.Fatal(err)
	}
	var err error
	registry, err = compileRouteAuthority(router, map[string]routeAuthority{
		"GET /api/v1/custom-attributes":                needs(authz.CustomAttributesRead),
		"POST /api/v1/custom-attributes":               needs(authz.CustomAttributesManage),
		"PUT /api/v1/custom-attributes/values":         needs(authz.CustomAttributesManage),
		"POST /api/v1/custom-attributes/values/import": needs(authz.CustomAttributesManage),
	})
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		Definitions customattribute.Definitions
		Values      []customattribute.Value
	}
	get := func(query string, status int) result {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, readScopeOrigin+"/api/v1/custom-attributes"+query, nil)
		addBrowserSessionCredentials(req, creds.SessionToken, creds.CSRFToken)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("GET custom attributes %q: got HTTP %d, want %d", query, w.Code, status)
		}
		var got result
		if status == 200 {
			if json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Definitions.Definitions) != 1 || got.Definitions.Definitions[0].Name != def.Name || got.Definitions.Revision != 1 {
				t.Fatal("missing definition metadata")
			}
			if query != "" && (strings.Contains(w.Body.String(), def.Script.Body) || strings.Contains(w.Body.String(), `"script":`) || strings.Contains(w.Body.String(), other)) {
				t.Fatal("filtered read included script or another device")
			}
		}
		return got
	}
	all := get("", 200)
	if len(all.Values) != 2 || all.Definitions.Definitions[0].Script == nil || all.Definitions.Definitions[0].Script.Body != def.Script.Body {
		t.Fatal("unfiltered list lost observations or editable definition")
	}
	query := "?deviceId=" + first
	one := get(query, 200)
	if len(one.Values) != 1 {
		t.Fatal("want only the selected endpoint")
	}
	v := one.Values[0]
	if v.DeviceID != first || v.DefinitionID != def.DefinitionID || v.ValueType != "integer" || v.Source != "script" || v.Value != float64(0) || !v.Stale || v.LastError != "timed-out" || v.ScriptRevision != 1 || !v.CollectedAt.Equal(observed) || v.LastAttemptAt == nil || !v.LastAttemptAt.Equal(attempt) {
		t.Fatal("missing typed last good observation or failed attempt")
	}
	for _, bad := range []string{"?deviceId", "?deviceId=", "?deviceId=bad", "?deviceId=AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "?deviceId=%zz", "?unknown=" + first, query + "&deviceId=" + first, query + "&extra=1", query + "&bad=%zz", query + "&"} {
		get(bad, 400)
	}
	scope.restricted = true
	get(query, 403)
	scope.restricted = false
	reader, readerCreds := seedReadScopeSession(ctx, t, h, authz.Auditor)
	role := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Fleet only',1,$2,now(),$2,now())`, role, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read')`, role); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE users SET role='custom',custom_role_id=$2 WHERE id=$1`, reader.UserID, role); err != nil {
		t.Fatal(err)
	}
	creds = readerCreds
	get("", 401)
	get(query, 401)
}
