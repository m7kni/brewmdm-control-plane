package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// assignmentsWire decodes the page without the production types so the proof
// reads the bytes a browser would parse, key set included.
type assignmentsWire struct {
	DeclarationID string                       `json:"declarationId"`
	ReadAt        string                       `json:"readAt"`
	Items         []map[string]json.RawMessage `json:"items"`
	NextCursor    *string                      `json:"nextCursor"`
}

func assignmentsReadServer(t *testing.T, pool *pgxpool.Pool, limits adminapi.Limits) *httptest.Server {
	t.Helper()
	router, err := NewRouter(RouterConfig{ReleaseVersion: "assignments-test", Ready: mdmDeclarationRouterReady{},
		MDMDeclarationsRead: &MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100, Limits: limits},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	server.Client().Timeout = 15 * time.Second
	return server
}

func assignmentsPath(declaration uuid.UUID, query string) func(*http.Request) {
	return func(r *http.Request) {
		r.URL.Path = "/api/v1/mdm/declarations/" + declaration.String() + "/assignments"
		r.URL.RawQuery = query
	}
}

func seedAssignmentsEnrolment(ctx context.Context, t *testing.T, pool *pgxpool.Pool, index int) uuid.UUID {
	t.Helper()
	id := uuid.New()
	channel := "assignments-read-device-" + strconv.Itoa(index)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ($1, 'macOS', '26.0', 'macos', 'Mac')`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $2, 'device', 'com.example.assignments-read', 'magic', 'aa', true, 1, true)`, id, channel); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMDMDeclarationAssignmentsReadPagesOwnershipAndBoundaries(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	identities := []mountedSyncIdentity{}
	for index, role := range []string{"owner", "admin", "operator", "auditor"} {
		identities = append(identities, seedDeclarationsReader(ctx, t, h, index, role))
	}
	reader := identities[3]
	// Five enrolments: the four seeded readers' devices plus one more.
	enrolments := []uuid.UUID{seedAssignmentsEnrolment(ctx, t, pool, 100)}
	for _, identity := range identities {
		enrolments = append(enrolments, identity.enrolment)
	}
	declarationID, err := declarative.NewPostgresEngine(pool, false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.assignments-read", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: enrolments})
	if err != nil {
		t.Fatal(err)
	}
	// A second declaration's assignment to an overlapping device must not leak.
	otherID, err := declarative.NewPostgresEngine(pool, false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.assignments-other", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: enrolments[:1]})
	if err != nil {
		t.Fatal(err)
	}
	sorted := make([]string, 0, len(enrolments))
	for _, id := range enrolments {
		sorted = append(sorted, id.String())
	}
	sort.Strings(sorted)
	// The first and last in key order are cohort-owned.
	cohort := map[string]bool{sorted[0]: true, sorted[len(sorted)-1]: true}
	for id := range cohort {
		if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_declaration_assignments SET cohort_workload_id=$1 WHERE declaration_id=$2 AND enrolment_id=$3`, uuid.New(), declarationID, id); err != nil {
			t.Fatal(err)
		}
	}
	limits := adminapi.Limits{PageItems: 2, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20}
	server := assignmentsReadServer(t, pool, limits)

	read := func(identity mountedSyncIdentity, declaration uuid.UUID, query string) (int, string) {
		return declarationsReadHTTP(t, server, identity, assignmentsPath(declaration, query))
	}
	decode := func(body string) assignmentsWire {
		t.Helper()
		var page assignmentsWire
		if err := json.Unmarshal([]byte(body), &page); err != nil {
			t.Fatalf("page does not decode: %v: %s", err, body)
		}
		return page
	}

	// Every FleetRead role pages the whole set in key order, two at a time.
	for _, identity := range identities {
		var collected []string
		ownerships := map[string]string{}
		query := ""
		for pageNumber := 0; pageNumber < 5; pageNumber++ {
			status, body := read(identity, declarationID, query)
			if status != 200 {
				t.Fatalf("page %d status=%d body=%s", pageNumber, status, body)
			}
			if strings.Contains(body, `"payload"`) || strings.Contains(body, "push_magic") || strings.Contains(body, otherID.String()) {
				t.Fatalf("sensitive or foreign content: %s", body)
			}
			page := decode(body)
			if page.DeclarationID != declarationID.String() || page.ReadAt == "" {
				t.Fatalf("page identity: %s", body)
			}
			if len(page.Items) == 0 || uint64(len(page.Items)) > limits.PageItems {
				t.Fatalf("page size %d outside 1..%d: %s", len(page.Items), limits.PageItems, body)
			}
			lastID := ""
			for _, item := range page.Items {
				keys := make([]string, 0, len(item))
				for key := range item {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				if !reflect.DeepEqual(keys, []string{"assignedAt", "enrolmentId", "ownership"}) {
					t.Fatalf("item keys %v", keys)
				}
				var id, ownership string
				if json.Unmarshal(item["enrolmentId"], &id) != nil || json.Unmarshal(item["ownership"], &ownership) != nil {
					t.Fatalf("item values: %s", body)
				}
				collected = append(collected, id)
				ownerships[id] = ownership
				lastID = id
			}
			if page.NextCursor == nil {
				if pageNumber != 2 {
					t.Fatalf("last page at %d, want 2: %s", pageNumber, body)
				}
				break
			}
			if *page.NextCursor != lastID {
				t.Fatalf("nextCursor is not the last item: %s", body)
			}
			query = "cursor=" + url.QueryEscape(*page.NextCursor)
		}
		if !reflect.DeepEqual(collected, sorted) {
			t.Fatalf("paged set\n got %v\nwant %v", collected, sorted)
		}
		for id, ownership := range ownerships {
			want := "direct"
			if cohort[id] {
				want = "cohort"
			}
			if ownership != want {
				t.Fatalf("ownership of %s = %s, want %s", id, ownership, want)
			}
		}
	}

	// A declaration with no assignment is an empty, final page.
	emptyID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES ($1,'activation','com.apple.activation.simple','com.example.assignments-empty')`, emptyID); err != nil {
		t.Fatal(err)
	}
	status, body := read(reader, emptyID, "")
	empty := assignmentsWire{}
	if status != 200 || json.Unmarshal([]byte(body), &empty) != nil || len(empty.Items) != 0 || empty.NextCursor != nil || !strings.Contains(body, `"items":[]`) || !strings.Contains(body, `"nextCursor":null`) {
		t.Fatalf("empty declaration status=%d body=%s", status, body)
	}
	// Exactly one full page has no next cursor.
	exactID, err := declarative.NewPostgresEngine(pool, false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.assignments-exact", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: enrolments[:2]})
	if err != nil {
		t.Fatal(err)
	}
	status, body = read(reader, exactID, "")
	if status != 200 || decode(body).NextCursor != nil || len(decode(body).Items) != 2 {
		t.Fatalf("exact page status=%d body=%s", status, body)
	}
	// An unknown declaration is a 404 that names nothing.
	unknown := uuid.New()
	status, body = read(reader, unknown, "")
	if status != 404 || strings.Contains(body, unknown.String()) {
		t.Fatalf("unknown declaration status=%d body=%s", status, body)
	}

	// Strict GET boundary: each of these is refused and leaks no identifier.
	cursor := sorted[0]
	for name, alter := range map[string]func(*http.Request){
		"no csrf":          func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"foreign origin":   func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") },
		"cross site":       func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"navigate mode":    func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") },
		"content type":     func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		"idempotency key":  func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-a-read-header-1234") },
		"force query":      func(r *http.Request) { r.URL.ForceQuery = true },
		"unknown member":   func(r *http.Request) { r.URL.RawQuery = "tenantId=" + uuid.NewString() },
		"page size member": func(r *http.Request) { r.URL.RawQuery = "pageSize=1" },
		"cursor and extra": func(r *http.Request) { r.URL.RawQuery = "cursor=" + cursor + "&limit=1" },
		"duplicate cursor": func(r *http.Request) { r.URL.RawQuery = "cursor=" + cursor + "&cursor=" + cursor },
		"empty cursor":     func(r *http.Request) { r.URL.RawQuery = "cursor=" },
		"non uuid cursor":  func(r *http.Request) { r.URL.RawQuery = "cursor=not-a-uuid" },
		"uppercase cursor": func(r *http.Request) { r.URL.RawQuery = "cursor=" + strings.ToUpper(cursor) },
		"nil uuid cursor":  func(r *http.Request) { r.URL.RawQuery = "cursor=" + uuid.Nil.String() },
		"braced cursor":    func(r *http.Request) { r.URL.RawQuery = "cursor=" + url.QueryEscape("{"+cursor+"}") },
		"malformed query":  func(r *http.Request) { r.URL.RawQuery = "cursor=%zz" },
		"oversize cursor":  func(r *http.Request) { r.URL.RawQuery = "cursor=" + strings.Repeat("a", 4097) },
		"non uuid declaration": func(r *http.Request) {
			r.URL.Path = "/api/v1/mdm/declarations/not-a-uuid/assignments"
		},
		"uppercase declaration": func(r *http.Request) {
			r.URL.Path = "/api/v1/mdm/declarations/" + strings.ToUpper(declarationID.String()) + "/assignments"
		},
	} {
		status, body := declarationsReadHTTP(t, server, reader, func(r *http.Request) {
			assignmentsPath(declarationID, "")(r)
			alter(r)
		})
		if (status != 400 && status != 401) || strings.Contains(body, sorted[1]) {
			t.Fatalf("%s: status=%d body=%s", name, status, body)
		}
	}
	// 400 specifically for the shapes that are not an auth failure.
	for _, query := range []string{"pageSize=1", "cursor=", "cursor=not-a-uuid", "cursor=" + strings.ToUpper(cursor)} {
		if status, body := read(reader, declarationID, query); status != 400 {
			t.Fatalf("query %q status=%d body=%s", query, status, body)
		}
	}
	// Unauthenticated, and revoked after the fact.
	status, body = declarationsReadHTTP(t, server, mountedSyncIdentity{}, assignmentsPath(declarationID, ""))
	if status != 401 || strings.Contains(body, sorted[1]) {
		t.Fatalf("unauthenticated status=%d body=%s", status, body)
	}

	// A repository fault is unavailable, never an empty page.
	if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_declaration_assignments RENAME TO mdm_declaration_assignments_fault`); err != nil {
		t.Fatal(err)
	}
	status, body = read(reader, declarationID, "")
	if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_declaration_assignments_fault RENAME TO mdm_declaration_assignments`); err != nil {
		t.Fatal(err)
	}
	if status != 503 || strings.Contains(body, `"items"`) {
		t.Fatalf("repository fault status=%d body=%s", status, body)
	}

	// The response bound is enforced on the serialized page.
	tight := assignmentsReadServer(t, pool, adminapi.Limits{PageItems: 2, CursorUTF8Bytes: 4096, ResponseBytes: 64})
	status, body = declarationsReadHTTP(t, tight, reader, assignmentsPath(declarationID, ""))
	if status != 503 || strings.Contains(body, `"items"`) {
		t.Fatalf("response bound status=%d body=%s", status, body)
	}

	// Revocation is re-resolved from the database on every read.
	if _, err := pool.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, reader.session.ID); err != nil {
		t.Fatal(err)
	}
	if status, _ = read(reader, declarationID, ""); status != 401 {
		t.Fatalf("revoked session status=%d", status)
	}
}

func TestMDMDeclarationAssignmentsReadLimitsAndOpenAPI(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pool := &pgxpool.Pool{}
	// The zero value means the embedded limits source; a partial override is refused.
	if err := MountMDMDeclarationsReadRoutes(chi.NewRouter(), MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100}); err != nil {
		t.Fatalf("embedded limits refused: %v", err)
	}
	if err := MountMDMDeclarationsReadRoutes(chi.NewRouter(), MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100, Limits: adminapi.Limits{PageItems: 5}}); err == nil {
		t.Fatal("partial limits accepted")
	}
	router := chi.NewRouter()
	if err := MountMDMDeclarationsReadRoutes(router, MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100}); err != nil {
		t.Fatal(err)
	}
	mounted := false
	if err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		mounted = mounted || (method == http.MethodGet && route == "/api/v1/mdm/declarations/{declarationId}/assignments")
		return nil
	}); err != nil || !mounted {
		t.Fatalf("assignments route not mounted: %v", err)
	}

	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMDeclarationsReadOpenAPI(document)
	operation := document["paths"].(map[string]any)["/api/v1/mdm/declarations/{declarationId}/assignments"].(map[string]any)["get"].(map[string]any)
	encoded, err := json.Marshal(operation)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(encoded, &generic); err != nil {
		t.Fatal(err)
	}
	page := generic["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if page["additionalProperties"] != false {
		t.Fatalf("page schema is not closed: %v", page)
	}
	properties := page["properties"].(map[string]any)
	if got := keysOf(properties); !reflect.DeepEqual(got, []string{"declarationId", "items", "nextCursor", "readAt"}) {
		t.Fatalf("page keys %v", got)
	}
	items := properties["items"].(map[string]any)
	if uint64(items["maxItems"].(float64)) != limits.PageItems {
		t.Fatalf("maxItems %v is not pageItems %d", items["maxItems"], limits.PageItems)
	}
	item := items["items"].(map[string]any)
	if item["additionalProperties"] != false {
		t.Fatalf("item schema is not closed: %v", item)
	}
	itemProperties := item["properties"].(map[string]any)
	if got := keysOf(itemProperties); !reflect.DeepEqual(got, []string{"assignedAt", "enrolmentId", "ownership"}) {
		t.Fatalf("item keys %v", got)
	}
	ownership := itemProperties["ownership"].(map[string]any)
	if !reflect.DeepEqual(ownership["enum"], []any{"direct", "cohort", "all-devices"}) {
		t.Fatalf("ownership enum %v", ownership)
	}
	for _, value := range []string{"direct:", "cohort:", "all-devices:"} {
		if description, _ := ownership["description"].(string); !strings.Contains(description, value) {
			t.Fatalf("ownership description does not explain %s %v", value, ownership)
		}
	}
	names := map[string]bool{}
	for _, parameter := range generic["parameters"].([]any) {
		names[parameter.(map[string]any)["name"].(string)] = true
		if parameter.(map[string]any)["name"] == "cursor" {
			if uint64(parameter.(map[string]any)["schema"].(map[string]any)["maxLength"].(float64)) != limits.CursorUTF8Bytes {
				t.Fatalf("cursor bound %v", parameter)
			}
		}
	}
	for _, required := range []string{"declarationId", "cursor", "X-CSRF-Token", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
		if !names[required] {
			t.Fatalf("missing parameter %s", required)
		}
	}
}

func keysOf(value map[string]any) []string {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
