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
	// Under #86 AC1, a device-group scoped caller may read one permitted
	// device's attribute observations via ?deviceId=<id>, while the unfiltered
	// fleet collection stays forbidden (403) and out-of-scope or malformed
	// device IDs hide as not found (404).
	scope.restricted = true
	get("", 403)
	scopedOne := get(query, 200)
	if len(scopedOne.Values) != 1 || scopedOne.Values[0].DeviceID != first {
		t.Fatalf("scoped filtered read = %+v, want only %s", scopedOne.Values, first)
	}
	get("?deviceId="+other, 404)
	get("?deviceId="+uuid.NewString(), 404)
	get("?deviceId=bad", 404)
	scope.restricted = false
	reader, readerCreds := seedReadScopeSession(ctx, t, h, authz.Auditor)
	role := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Fleet only',1,$2,now(),$2,now())`, role, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read')`, role); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, reader.UserID, role); err != nil {
		t.Fatal(err)
	}
	creds = readerCreds
	get("", 401)
	get(query, 401)
}

func TestOwnerCustomAttributeScopedUserReadsPermittedDeviceOnly(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startAPITokenHarness(t)
	owner, _ := seedReadScopeSession(ctx, t, h, authz.Owner)
	scoped, scopedCreds := seedReadScopeSession(ctx, t, h, authz.Operator)
	pool := h.ApplicationPool()
	service := customattribute.NewService(pool)
	def := customattribute.Definition{
		DefinitionID: uuid.NewString(),
		Name:         "Department code",
		ValueType:    "string",
		Script:       &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo ops", IntervalSeconds: 3600},
	}
	if _, err := service.Create(ctx, owner, 0, []customattribute.Definition{def}); err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	inDev := seedReadScopeDevice(ctx, t, h, owner.UserID, "In Scope Mac", observed)
	outDev := seedReadScopeDevice(ctx, t, h, owner.UserID, "Out Scope Mac", observed)
	for _, item := range []struct {
		device string
		value  string
	}{{inDev, "lon"}, {outDev, "par"}} {
		if err := service.ApplyScriptResult(ctx, item.device, customattribute.ScriptResult{
			DefinitionID:   def.DefinitionID,
			ScriptRevision: 1,
			ValueType:      "string",
			StartedAt:      observed,
			Value:          item.value,
		}); err != nil {
			t.Fatal(err)
		}
	}

	groupID := uuid.NewString()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'London',1,$2,$3,$3)`, []any{groupID, owner.UserID, observed}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'London',$2,$3,$4)`, []any{groupID, make([]byte, 32), owner.UserID, observed}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, []any{groupID, inDev}},
		{`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=$3 WHERE user_id=$1`, []any{scoped.UserID, owner.UserID, observed}},
		{`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, []any{scoped.UserID, groupID}},
	} {
		if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("seed scope: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	authStore := auth.NewStore(pool)
	router := chi.NewRouter()
	var registry routeAuthorityRegistry
	router.Use(routeAuthorityBoundary(router, &registry), deviceGroupScopeBoundary(authStore))
	if err := MountOwnerCustomAttributeRoutes(router, OwnerCustomAttributeRoutesConfig{
		Sessions:       authStore,
		Service:        service,
		ExpectedOrigin: readScopeOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	registry, err = compileRouteAuthority(router, map[string]routeAuthority{
		"GET /api/v1/custom-attributes":                needs(authz.CustomAttributesRead),
		"POST /api/v1/custom-attributes":               needs(authz.CustomAttributesManage),
		"PUT /api/v1/custom-attributes/values":         needs(authz.CustomAttributesManage),
		"POST /api/v1/custom-attributes/values/import": needs(authz.CustomAttributesManage),
	})
	if err != nil {
		t.Fatal(err)
	}

	request := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, readScopeOrigin+"/api/v1/custom-attributes"+query, nil)
		addBrowserSessionCredentials(req, scopedCreds.SessionToken, scopedCreds.CSRFToken)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// Unfiltered collection is refused with 403.
	if w := request(""); w.Code != http.StatusForbidden {
		t.Fatalf("unfiltered GET = %d (%s), want 403", w.Code, w.Body)
	}
	// Permitted device succeeds with 200 and returns only that device's values (no script bodies).
	okResp := request("?deviceId=" + inDev)
	if okResp.Code != http.StatusOK {
		t.Fatalf("in-scope GET = %d (%s), want 200", okResp.Code, okResp.Body)
	}
	var payload struct {
		Definitions customattribute.Definitions `json:"definitions"`
		Values      []customattribute.Value     `json:"values"`
	}
	if err := json.Unmarshal(okResp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(payload.Values) != 1 || payload.Values[0].DeviceID != inDev || payload.Values[0].Value != "lon" {
		t.Fatalf("in-scope values = %+v, want [%s=lon]", payload.Values, inDev)
	}
	if strings.Contains(okResp.Body.String(), def.Script.Body) || strings.Contains(okResp.Body.String(), outDev) {
		t.Fatalf("in-scope response leaked script or out-of-scope device: %s", okResp.Body)
	}
	// Out-of-scope and missing devices return the same 404.
	outResp := request("?deviceId=" + outDev)
	missingResp := request("?deviceId=" + uuid.NewString())
	if outResp.Code != http.StatusNotFound || missingResp.Code != http.StatusNotFound {
		t.Fatalf("out=%d missing=%d, want both 404", outResp.Code, missingResp.Code)
	}
	// Malformed or extra parameters fail closed.
	if w := request("?deviceId=" + inDev + "&extra=1"); w.Code != http.StatusNotFound {
		t.Fatalf("extra query param = %d, want 404", w.Code)
	}
}
