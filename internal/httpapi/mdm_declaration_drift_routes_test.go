package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

type driftWire struct {
	ReadAt     string                       `json:"readAt"`
	Items      []map[string]json.RawMessage `json:"items"`
	NextCursor *string                      `json:"nextCursor"`
}

func driftPath(query string) func(*http.Request) {
	return func(r *http.Request) {
		r.URL.Path = "/api/v1/mdm/declaration-drift"
		r.URL.RawQuery = query
	}
}

const driftTestManifest = `{"Declarations":{"Activations":[],"Configurations":[{"Identifier":"com.example.sent","ServerToken":"one"}],"Assets":[],"Management":[]},"DeclarationsToken":"token"}`

// seedDriftState gives one enrolment a manifest and, when reported is not empty,
// a declarations report written in the device's current (or an earlier) generation.
func seedDriftState(ctx context.Context, t *testing.T, pool *pgxpool.Pool, enrolment uuid.UUID, manifest, reported string, earlierGeneration bool) {
	t.Helper()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	if manifest != "" {
		exec(`INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation) VALUES ($1,'token',$2::jsonb,1)`, enrolment, manifest)
	}
	if reported == "" {
		return
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment)
	report := uuid.New()
	exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,sha256(convert_to($4::text,'UTF8')),
 (SELECT device.authentication_generation FROM mdm_devices device JOIN mdm_enrolments enrolment ON enrolment.device_channel_id=device.device_channel_id WHERE enrolment.id=$2 AND NOT $3))`, report, enrolment, earlierGeneration, report.String())
	exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations',$2::jsonb,clock_timestamp(),$3)`, enrolment, reported, report)
	exec(`INSERT INTO mdm_declaration_status_ingest (enrolment_id,last_report_id,last_report_at) VALUES ($1,$2,clock_timestamp())`, enrolment, report)
}

func TestMDMDeclarationDriftReadPagesVerdictsAndBoundaries(t *testing.T) {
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
	declarationID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES ($1,'configuration','com.apple.configuration.passcode.settings','com.example.drift-route')`, declarationID); err != nil {
		t.Fatal(err)
	}
	want := map[uuid.UUID]string{}
	add := func(index int, verdict, manifest, reported string, earlier, assign bool) {
		id := seedAssignmentsEnrolment(ctx, t, pool, 300+index)
		if assign {
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_assignments (id,declaration_id,enrolment_id) VALUES (gen_random_uuid(),$1,$2)`, declarationID, id); err != nil {
				t.Fatal(err)
			}
		}
		seedDriftState(ctx, t, pool, id, manifest, reported, earlier)
		want[id] = verdict
	}
	matched := `{"configurations":[{"identifier":"com.example.sent","server-token":"one","active":true,"valid":"valid"}]}`
	stale := `{"configurations":[{"identifier":"com.example.sent","server-token":"two","active":true,"valid":"valid"}]}`
	add(0, "in-sync", driftTestManifest, matched, false, true)
	add(1, "drifting", driftTestManifest, stale, false, true)
	add(2, "unreported", driftTestManifest, "", false, true)
	add(3, "unreported", driftTestManifest, matched, true, true)
	add(4, "not-targeted", "", "", false, false)
	// An iPhone is never listed.
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ('drift-route-iphone','iOS','26.0','ios','iPhone')`); err != nil {
		t.Fatal(err)
	}
	iphone := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1,'drift-route-iphone','drift-route-iphone','device','topic','magic','aa',true,1,true)`, iphone); err != nil {
		t.Fatal(err)
	}
	limits := adminapi.Limits{PageItems: 3, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20}
	server := assignmentsReadServer(t, pool, limits)
	read := func(identity mountedSyncIdentity, query string) (int, string) {
		return declarationsReadHTTP(t, server, identity, driftPath(query))
	}

	// Every FleetRead role pages the whole macOS set in key order.
	for _, identity := range identities {
		got := map[string]string{}
		var order []string
		query := ""
		for pageNumber := 0; pageNumber < 10; pageNumber++ {
			status, body := read(identity, query)
			if status != 200 {
				t.Fatalf("page %d status=%d body=%s", pageNumber, status, body)
			}
			if strings.Contains(body, "com.example.sent") || strings.Contains(body, "server-token") || strings.Contains(body, iphone.String()) {
				t.Fatalf("value or non-macOS content in page: %s", body)
			}
			var page driftWire
			if err := json.Unmarshal([]byte(body), &page); err != nil || page.ReadAt == "" || len(page.Items) == 0 || uint64(len(page.Items)) > limits.PageItems {
				t.Fatalf("page shape: %v %s", err, body)
			}
			for _, item := range page.Items {
				keys := make([]string, 0, len(item))
				for key := range item {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				if !reflect.DeepEqual(keys, []string{"assignedCount", "channel", "enrolmentId", "lastReportAt", "verdict"}) {
					t.Fatalf("item keys %v", keys)
				}
				var id, verdict string
				if json.Unmarshal(item["enrolmentId"], &id) != nil || json.Unmarshal(item["verdict"], &verdict) != nil {
					t.Fatalf("item values: %s", body)
				}
				got[id] = verdict
				order = append(order, id)
			}
			if page.NextCursor == nil {
				break
			}
			if *page.NextCursor != order[len(order)-1] {
				t.Fatalf("nextCursor is not the last item: %s", body)
			}
			query = "cursor=" + url.QueryEscape(*page.NextCursor)
		}
		if !sort.StringsAreSorted(order) {
			t.Fatalf("not in ascending enrolment order: %v", order)
		}
		for id, verdict := range want {
			if got[id.String()] != verdict {
				t.Fatalf("%s: verdict %q, want %q", id, got[id.String()], verdict)
			}
			if verdict == "unreported" && got[id.String()] == "in-sync" {
				t.Fatal("unreported read as in-sync")
			}
		}
		// Four reader Macs and the five seeded Macs, nothing else.
		if len(got) != 9 {
			t.Fatalf("listed %d enrolments, want 9: %v", len(got), got)
		}
	}

	// Strict GET boundary.
	cursor := uuid.NewString()
	for name, alter := range map[string]func(*http.Request){
		"no csrf":          func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"foreign origin":   func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") },
		"cross site":       func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"content type":     func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		"idempotency key":  func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-a-read-header-1234") },
		"unknown member":   func(r *http.Request) { r.URL.RawQuery = "tenantId=" + uuid.NewString() },
		"page size member": func(r *http.Request) { r.URL.RawQuery = "pageSize=1" },
		"cursor and extra": func(r *http.Request) { r.URL.RawQuery = "cursor=" + cursor + "&limit=1" },
		"non uuid cursor":  func(r *http.Request) { r.URL.RawQuery = "cursor=not-a-uuid" },
		"uppercase cursor": func(r *http.Request) { r.URL.RawQuery = "cursor=" + strings.ToUpper(cursor) },
		"force query":      func(r *http.Request) { r.URL.ForceQuery = true },
	} {
		status, body := declarationsReadHTTP(t, server, reader, func(r *http.Request) {
			driftPath("")(r)
			alter(r)
		})
		if (status != 400 && status != 401) || strings.Contains(body, `"items"`) {
			t.Fatalf("%s: status=%d body=%s", name, status, body)
		}
	}
	for _, query := range []string{"pageSize=1", "cursor=", "cursor=not-a-uuid"} {
		if status, body := read(reader, query); status != 400 {
			t.Fatalf("query %q status=%d body=%s", query, status, body)
		}
	}
	if status, _ := declarationsReadHTTP(t, server, mountedSyncIdentity{}, driftPath("")); status != 401 {
		t.Fatalf("unauthenticated status=%d", status)
	}

	// A repository fault is unavailable, never an empty page.
	if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_declaration_assignments RENAME TO mdm_declaration_assignments_fault`); err != nil {
		t.Fatal(err)
	}
	status, body := read(reader, "")
	if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_declaration_assignments_fault RENAME TO mdm_declaration_assignments`); err != nil {
		t.Fatal(err)
	}
	if status != 503 || strings.Contains(body, `"items"`) {
		t.Fatalf("repository fault status=%d body=%s", status, body)
	}

	// The response bound is enforced on the serialized page.
	tight := assignmentsReadServer(t, pool, adminapi.Limits{PageItems: 3, CursorUTF8Bytes: 4096, ResponseBytes: 64})
	if status, body := declarationsReadHTTP(t, tight, reader, driftPath("")); status != 503 || strings.Contains(body, `"items"`) {
		t.Fatalf("response bound status=%d body=%s", status, body)
	}

	// Revocation is re-resolved from the database on every read.
	if _, err := pool.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, reader.session.ID); err != nil {
		t.Fatal(err)
	}
	if status, _ := read(reader, ""); status != 401 {
		t.Fatalf("revoked session status=%d", status)
	}
}

func TestMDMDeclarationDriftReadMountedAndInOpenAPI(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountMDMDeclarationsReadRoutes(router, MDMDeclarationsReadRoutesConfig{Pool: &pgxpool.Pool{}, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100}); err != nil {
		t.Fatal(err)
	}
	mounted := false
	if err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		mounted = mounted || (method == http.MethodGet && route == "/api/v1/mdm/declaration-drift")
		return nil
	}); err != nil || !mounted {
		t.Fatalf("drift route not mounted: %v", err)
	}
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMDeclarationsReadOpenAPI(document)
	path, present := document["paths"].(map[string]any)["/api/v1/mdm/declaration-drift"].(map[string]any)
	if !present {
		t.Fatal("drift path missing from OpenAPI")
	}
	encoded, err := json.Marshal(path["get"])
	if err != nil {
		t.Fatal(err)
	}
	var operation map[string]any
	if err := json.Unmarshal(encoded, &operation); err != nil {
		t.Fatal(err)
	}
	page := operation["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := page["properties"].(map[string]any)
	if page["additionalProperties"] != false || !reflect.DeepEqual(keysOf(properties), []string{"items", "nextCursor", "readAt"}) {
		t.Fatalf("page schema: %v", page)
	}
	items := properties["items"].(map[string]any)
	if uint64(items["maxItems"].(float64)) != limits.PageItems {
		t.Fatalf("maxItems %v is not pageItems %d", items["maxItems"], limits.PageItems)
	}
	item := items["items"].(map[string]any)
	itemProperties := item["properties"].(map[string]any)
	if item["additionalProperties"] != false || !reflect.DeepEqual(keysOf(itemProperties), []string{"assignedCount", "channel", "enrolmentId", "lastReportAt", "verdict"}) {
		t.Fatalf("item schema: %v", item)
	}
	verdicts := fmt.Sprint(itemProperties["verdict"].(map[string]any)["enum"])
	if verdicts != "[in-sync drifting unreported not-targeted]" {
		t.Fatalf("verdict enum %s", verdicts)
	}
}
