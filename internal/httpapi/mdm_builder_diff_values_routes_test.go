package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
)

// valuesServer mounts the value-free fleet.read reads and the Owner-only value
// read on one router, the way NewRouter composes them, with a response bound.
func valuesServer(t *testing.T, pool *pgxpool.Pool, responseBytes uint64) func(mountedSyncIdentity, string, func(*http.Request)) (int, string) {
	t.Helper()
	routes := mdmBuilderRoutes{config: MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: responseBytes}, browser: ownerEnrollmentRoutes{sessions: auth.NewStore(pool), expectedOrigin: ownerEnrollmentTestOrigin}}
	router := chi.NewRouter()
	routes.mountLibraryReads(router)
	routes.mountOwnerValueReads(router)
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	server.Client().Timeout = 15 * time.Second
	return func(identity mountedSyncIdentity, path string, alter func(*http.Request)) (int, string) {
		return declarationsReadHTTP(t, server, identity, func(request *http.Request) {
			request.URL.Path = path
			if alter != nil {
				alter(request)
			}
		})
	}
}

type valueChangeRead struct {
	Path     string          `json:"path"`
	Keys     []string        `json:"keys"`
	Change   string          `json:"change"`
	FromKind *string         `json:"fromKind"`
	ToKind   *string         `json:"toKind"`
	Masked   bool            `json:"masked"`
	From     json.RawMessage `json:"from"`
	To       json.RawMessage `json:"to"`
}
type valueDiffRead struct {
	Declaration struct {
		ID string `json:"id"`
	} `json:"declaration"`
	From      struct{ ID string } `json:"from"`
	To        struct{ ID string } `json:"to"`
	Changes   []valueChangeRead   `json:"changes"`
	Truncated bool                `json:"truncated"`
}

func diffValuesPath(declaration, from, to string) string {
	return "/api/v1/mdm/builder/declarations/" + declaration + "/revisions/" + from + "/diff/" + to + "/values"
}

func diffPath(declaration, from, to string) string {
	return "/api/v1/mdm/builder/declarations/" + declaration + "/revisions/" + from + "/diff/" + to
}

const (
	oldWifiCanary   = "OLD-WIFI-SECRET-CANARY"
	newWifiCanary   = "NEW-WIFI-SECRET-CANARY"
	oldNestedCanary = "OLD-NESTED-SECRET-CANARY"
	newNestedCanary = "NEW-NESTED-SECRET-CANARY"
	identicalCanary = "UNCHANGED-SECRET-CANARY"
	oldPayload      = `{"MinimumLength":12,"Banner":"password reset needed","Wifi":{"Password":"` + oldWifiCanary + `","SSID":"corp","Pin":"` + identicalCanary + `"},"Profiles":[{"Name":"a","SharedSecret":"` + oldNestedCanary + `"}],"Gone":true}`
	newPayload      = `{"MinimumLength":14,"Banner":"password rotated","Wifi":{"Password":"` + newWifiCanary + `","SSID":"corp-2","Pin":"` + identicalCanary + `"},"Profiles":[{"Name":"b","SharedSecret":"` + newNestedCanary + `"}],"Added":{"Token":"` + newWifiCanary + `"}}`
)

// seedValueDeclaration stores two revisions of one operator declaration and,
// beside it, a second declaration whose revision is not this one's.
func seedValueDeclaration(ctx context.Context, t *testing.T, pool *pgxpool.Pool) (declaration, first, second, foreign string) {
	t.Helper()
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.passcode.settings','com.example.values')`, ids[0])
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, ids[1], ids[0], oldPayload)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,created_at) VALUES($1,$2,$3::jsonb,clock_timestamp()+interval '1 second')`, ids[2], ids[0], newPayload)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, ids[2], ids[0])
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.passcode.settings','com.example.other')`, ids[3])
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"MinimumLength":9}'::jsonb)`, ids[4], ids[3])
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, ids[4], ids[3])
	return ids[0].String(), ids[1].String(), ids[2].String(), ids[4].String()
}

func auditReads(ctx context.Context, t *testing.T, pool *pgxpool.Pool) []struct {
	actor, subject, data string
} {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT actor_user_id::text, subject_id::text, data::text FROM audit_events WHERE event_type=$1 ORDER BY id`, string(audit.MDMDeclarationRevisionValuesRead))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var result []struct{ actor, subject, data string }
	for rows.Next() {
		var row struct{ actor, subject, data string }
		if err := rows.Scan(&row.actor, &row.subject, &row.data); err != nil {
			t.Fatal(err)
		}
		result = append(result, row)
	}
	return result
}

func TestMDMBuilderDiffValuesWithholdsBothContainerSides(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	read := valuesServer(t, pool, 0)
	for _, member := range []string{
		`{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"fixture-data"}`,
		`{"PayloadType":"com.apple.declarations","Declarations":[{"Payload":{"Password":"fixture-data"}}]}`,
	} {
		for _, other := range []string{`[{"PayloadType":"com.apple.wifi.managed","PayloadContent":"fixture-data","Declarations":["opaque"]}]`, `[]`} {
			for _, reverse := range []bool{false, true} {
				from, to := `{"List":[`+member+`],"Label":"old"}`, `{"List":`+other+`,"Label":"new"}`
				if reverse {
					from, to = to, from
				}
				declaration, first, second := uuid.NewString(), uuid.NewString(), uuid.NewString()
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.passcode.settings',$2)`, declaration, "com.example."+declaration); err != nil {
					t.Fatal(err)
				}
				for id, payload := range map[string]string{first: from, second: to} {
					if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, id, declaration, payload); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := pool.Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, second, declaration); err != nil {
					t.Fatal(err)
				}
				status, body := read(owner, diffValuesPath(declaration, first, second), nil)
				var diff valueDiffRead
				if status != 200 || json.Unmarshal([]byte(body), &diff) != nil || diff.Truncated || len(diff.Changes) != 2 {
					t.Fatalf("owner container diff failed: status=%d changes=%d truncated=%t", status, len(diff.Changes), diff.Truncated)
				}
				for _, change := range diff.Changes {
					if change.Path == "List" {
						if !change.Masked || string(change.From) != "null" || string(change.To) != "null" {
							t.Error("owner must withhold both container sides")
						}
					} else if change.Path != "Label" || change.Masked || string(change.From) == "null" || string(change.To) == "null" {
						t.Error("nonsecret change must remain visible")
					}
				}
			}
		}
	}
}

func TestMDMBuilderDiffValuesMaskRetainedCredentialAssetMetadata(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	oldHash, newHash := strings.Repeat("a", 64), strings.Repeat("b", 64)
	oldURL, newURL := "https://assets.example.test/old", "https://assets.example.test/new"
	payload := func(url, hash string, size int) string {
		return fmt.Sprintf(`{"Reference":{"DataURL":%q,"ContentType":"application/json","Hash-SHA-256":%q,"Size":%d}}`, url, hash, size)
	}
	for _, tc := range []struct {
		name, declarationType string
		masked                bool
	}{
		{"credential asset", "com.apple.asset.credential.userpassword", true},
		{"ordinary asset", "com.apple.asset.data", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			declaration, first, second, current := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'asset',$2,$3)`, declaration, tc.declarationType, "com.example."+declaration); err != nil {
				t.Fatal(err)
			}
			// Seed synthetic historical revision payloads directly. Active credential
			// authoring no longer writes either integrity field.
			for _, rev := range []struct{ id, payload string }{
				{first, payload(oldURL, oldHash, 123)},
				{second, payload(newURL, newHash, 456)},
				{current, `{"Reference":{"DataURL":"https://assets.example.test/current","ContentType":"application/json"}}`},
			} {
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, rev.id, declaration, rev.payload); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := pool.Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, current, declaration); err != nil {
				t.Fatal(err)
			}

			before := len(auditReads(ctx, t, pool))
			read := valuesServer(t, pool, 0)
			status, body := read(owner, diffValuesPath(declaration, first, second), nil)
			var diff valueDiffRead
			if status != http.StatusOK || json.Unmarshal([]byte(body), &diff) != nil || diff.Truncated || len(diff.Changes) != 3 {
				t.Fatalf("historical asset diff: status=%d changes=%d truncated=%t", status, len(diff.Changes), diff.Truncated)
			}
			byPath := make(map[string]valueChangeRead, len(diff.Changes))
			for _, change := range diff.Changes {
				byPath[change.Path] = change
			}
			at := func(path, from, to string, masked bool) {
				t.Helper()
				change, ok := byPath[path]
				if !ok || change.Masked != masked || string(change.From) != from || string(change.To) != to {
					t.Errorf("%s: want from=%s to=%s masked=%t", path, from, to, masked)
				}
			}
			at("Reference.DataURL", fmt.Sprintf("%q", oldURL), fmt.Sprintf("%q", newURL), false)
			if tc.masked {
				at("Reference.Hash-SHA-256", "null", "null", true)
				at("Reference.Size", "null", "null", true)
			} else {
				at("Reference.Hash-SHA-256", fmt.Sprintf("%q", oldHash), fmt.Sprintf("%q", newHash), false)
				at("Reference.Size", "123", "456", false)
			}

			reads := auditReads(ctx, t, pool)
			if len(reads) != before+1 {
				t.Fatalf("historical asset diff: added %d audit events, want 1", len(reads)-before)
			}
			// Event IDs are random UUIDs, so a new event can sort before an old one.
			matched := 0
			for _, entry := range reads {
				if entry.subject != declaration {
					continue
				}
				matched++
				var data map[string]any
				if entry.actor != owner.session.UserID || json.Unmarshal([]byte(entry.data), &data) != nil || len(data) != 3 || data["schemaVersion"] != float64(1) || data["fromRevisionId"] != first || data["toRevisionId"] != second {
					t.Error("historical asset diff: expected a value-free audit event for the requested revisions")
				}
			}
			if matched != 1 {
				t.Errorf("historical asset diff: found %d audit events for this declaration, want 1", matched)
			}
		})
	}
}

func TestMDMBuilderDiffValuesNeedFreshOwnerAndAreAudited(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	admin := seedDeclarationsReader(ctx, t, h, 1, "admin")
	operator := seedDeclarationsReader(ctx, t, h, 2, "operator")
	auditor := seedDeclarationsReader(ctx, t, h, 3, "auditor")
	stale := seedMountedSyncIdentity(ctx, t, h, 4, struct {
		name       string
		role       string
		stale      bool
		disabled   bool
		unproved   bool
		wrongScope bool
		want       int
	}{name: "stale-owner", role: "owner", stale: true})
	// Owner-role sessions that carry no authority: one no provider proved, a
	// recovery-scope session and one whose identity was disabled. None is
	// admitted at all, so each is refused before its role is asked (#1668).
	seedOwner := func(index int, unproved, wrongScope, disabled bool) mountedSyncIdentity {
		return seedMountedSyncIdentity(ctx, t, h, index, struct {
			name       string
			role       string
			stale      bool
			disabled   bool
			unproved   bool
			wrongScope bool
			want       int
		}{name: "owner-variant", role: "owner", unproved: unproved, wrongScope: wrongScope, disabled: disabled})
	}
	unproved, recovery, disabledIdentity := seedOwner(5, true, false, false), seedOwner(6, false, true, false), seedOwner(7, false, false, true)
	declaration, first, second, foreign := seedValueDeclaration(ctx, t, pool)
	read := valuesServer(t, pool, 0)
	path := diffValuesPath(declaration, first, second)

	// A fresh Owner sees the old and new values.
	status, body := read(owner, path, nil)
	var diff valueDiffRead
	if status != 200 || json.Unmarshal([]byte(body), &diff) != nil {
		t.Fatalf("owner status=%d body=%.400s", status, body)
	}
	if diff.Declaration.ID != declaration || diff.From.ID != first || diff.To.ID != second || diff.Truncated {
		t.Fatalf("diff envelope = %+v", diff)
	}
	byPath := map[string]valueChangeRead{}
	for _, change := range diff.Changes {
		byPath[change.Path] = change
	}
	wantPaths := []string{"Added", "Banner", "Gone", "MinimumLength", "Profiles", "Wifi.Password", "Wifi.SSID"}
	gotPaths := []string{}
	for name := range byPath {
		gotPaths = append(gotPaths, name)
	}
	sort.Strings(gotPaths)
	if !reflect.DeepEqual(gotPaths, wantPaths) {
		t.Fatalf("changed paths = %v, want %v (an unchanged secret must not appear)", gotPaths, wantPaths)
	}
	expectValues := func(name, from, to string, masked bool) {
		t.Helper()
		change, ok := byPath[name]
		if !ok || string(change.From) != from || string(change.To) != to || change.Masked != masked {
			t.Errorf("%s = %+v, want from=%s to=%s masked=%v", name, change, from, to, masked)
		}
	}
	expectValues("MinimumLength", `12`, `14`, false)
	expectValues("Banner", `"password reset needed"`, `"password rotated"`, false) // masking is by key name, never by a value's content
	expectValues("Wifi.SSID", `"corp"`, `"corp-2"`, false)
	expectValues("Gone", `true`, `null`, false)
	if gone := byPath["Gone"]; gone.FromKind == nil || *gone.FromKind != "boolean" || gone.ToKind != nil {
		t.Errorf("Gone kinds = %+v", gone)
	}
	// Secret-bearing keys are masked by key name even for the Owner.
	expectValues("Wifi.Password", `null`, `null`, true)
	expectValues("Added", `null`, `null`, true)
	expectValues("Profiles", `null`, `null`, true)
	for _, canary := range []string{oldWifiCanary, newWifiCanary, oldNestedCanary, newNestedCanary, identicalCanary} {
		if strings.Contains(body, canary) {
			t.Fatalf("owner body leaked %q: %s", canary, body)
		}
	}

	// The successful read left exactly one audit event, and it is value-free.
	reads := auditReads(ctx, t, pool)
	if len(reads) != 1 || reads[0].actor != owner.session.UserID || reads[0].subject != declaration {
		t.Fatalf("audit reads = %+v", reads)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(reads[0].data), &data); err != nil || len(data) != 3 || data["schemaVersion"] != float64(1) || data["fromRevisionId"] != first || data["toRevisionId"] != second {
		t.Fatalf("audit data = %s", reads[0].data)
	}
	for _, value := range []string{"MinimumLength", "Banner", "corp", "Wifi", "Password", oldWifiCanary, newWifiCanary} {
		if strings.Contains(reads[0].data, value) {
			t.Errorf("audit data carries %q: %s", value, reads[0].data)
		}
	}

	// Everyone else is refused with no values and no audit event: a fleet.read
	// role (operator or auditor), and an Owner session that is not fresh.
	for name, identity := range map[string]mountedSyncIdentity{"operator": operator, "auditor": auditor, "stale owner": stale} {
		status, body := read(identity, path, nil)
		if status != 403 || strings.Contains(body, `"changes"`) || strings.Contains(body, "corp") || strings.Contains(body, "MinimumLength") {
			t.Errorf("%s status=%d want 403 body=%.200s", name, status, body)
		}
	}
	if status, _ := read(mountedSyncIdentity{}, path, nil); status != 401 {
		t.Errorf("unauthenticated status=%d", status)
	}
	for name, tc := range map[string]struct {
		identity mountedSyncIdentity
		want     int
	}{
		"unproved owner session":       {unproved, 401},
		"recovery-scope owner session": {recovery, 401},
		"disabled-identity owner":      {disabledIdentity, 401},
	} {
		status, body := read(tc.identity, path, nil)
		if status != tc.want || strings.Contains(body, `"changes"`) || strings.Contains(body, "MinimumLength") {
			t.Errorf("%s status=%d want %d body=%.200s", name, status, tc.want, body)
		}
	}
	// The same fleet.read role still has the value-free diff.
	status, body = read(auditor, diffPath(declaration, first, second), nil)
	if status != 200 || !strings.Contains(body, `"fromKind"`) {
		t.Fatalf("fleet.read diff status=%d body=%.200s", status, body)
	}
	// Value-free by shape, not by probing digits: every change carries exactly
	// the path, keys, change and kinds, and no configured text appears.
	var valueFree struct {
		Changes []map[string]json.RawMessage `json:"changes"`
	}
	if json.Unmarshal([]byte(body), &valueFree) != nil || len(valueFree.Changes) != 7 {
		t.Fatalf("fleet.read diff = %s", body)
	}
	for _, change := range valueFree.Changes {
		members := []string{}
		for member := range change {
			members = append(members, member)
		}
		sort.Strings(members)
		if want := []string{"change", "fromKind", "keys", "path", "toKind"}; !reflect.DeepEqual(members, want) {
			t.Errorf("fleet.read change members = %v, want %v", members, want)
		}
	}
	for _, leaked := range []string{`"masked"`, "corp", "password reset", oldWifiCanary, newWifiCanary, identicalCanary} {
		if strings.Contains(body, leaked) {
			t.Errorf("fleet.read diff carries a value (%q): %s", leaked, body)
		}
	}

	// Another declaration's revision is refused, a malformed id is invalid, and
	// transport rules hold: CSRF on GET, no query, no body headers.
	for name, tc := range map[string]struct {
		path  string
		alter func(*http.Request)
		want  int
	}{
		"foreign to-revision":   {diffValuesPath(declaration, first, foreign), nil, 404},
		"foreign from-revision": {diffValuesPath(declaration, foreign, second), nil, 404},
		"unknown declaration":   {diffValuesPath(uuid.NewString(), first, second), nil, 404},
		"malformed revision":    {diffValuesPath(declaration, "not-a-uuid", second), nil, 400},
		"upper-case revision":   {diffValuesPath(declaration, strings.ToUpper(first), second), nil, 400},
		"query":                 {path, func(r *http.Request) { r.URL.RawQuery = "reveal=1" }, 400},
		"content type":          {path, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, 400},
		"missing csrf":          {path, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
	} {
		status, body := read(owner, tc.path, tc.alter)
		if status != tc.want || strings.Contains(body, `"changes"`) {
			t.Errorf("%s status=%d want %d body=%.200s", name, status, tc.want, body)
		}
	}
	if got := len(auditReads(ctx, t, pool)); got != 1 {
		t.Fatalf("refused reads left %d audit events, want only the one successful read", got)
	}

	// A successful Admin read is a second event.
	if status, body := read(admin, path, nil); status != 200 || !strings.Contains(body, `"changes"`) {
		t.Fatalf("Admin read status=%d", status)
	}
	if got := len(auditReads(ctx, t, pool)); got != 2 {
		t.Fatalf("audit events = %d, want 2", got)
	}
}

func TestMDMBuilderDiffValuesStayWithinTheResponseBound(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	declaration, first := uuid.NewString(), uuid.NewString()
	second := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.passcode.settings','com.example.bulk')`, declaration); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{}'::jsonb)`, first, declaration); err != nil {
		t.Fatal(err)
	}
	var bulk strings.Builder
	bulk.WriteString("{")
	for index := 0; index < 200; index++ {
		if index > 0 {
			bulk.WriteString(",")
		}
		fmt.Fprintf(&bulk, `"Key%03d":"%s"`, index, strings.Repeat("v", 100))
	}
	bulk.WriteString("}")
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,created_at) VALUES($1,$2,$3::jsonb,clock_timestamp()+interval '1 second')`, second, declaration, bulk.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, second, declaration); err != nil {
		t.Fatal(err)
	}
	path := diffValuesPath(declaration, first, second)

	// The configured bound (api/admin-api-limits.v1.json responseBytes) is the
	// default: 200 values of about 130 bytes fit and are not truncated.
	status, body := valuesServer(t, pool, 0)(owner, path, nil)
	var whole valueDiffRead
	if status != 200 || json.Unmarshal([]byte(body), &whole) != nil || whole.Truncated || len(whole.Changes) != 200 {
		t.Fatalf("default bound status=%d truncated=%v changes=%d", status, whole.Truncated, len(whole.Changes))
	}

	// A tighter bound keeps a stable sorted prefix and says it truncated; the
	// whole body, envelope included, never passes the bound.
	const bound = 4096
	status, body = valuesServer(t, pool, bound)(owner, path, nil)
	var limited valueDiffRead
	if status != 200 || json.Unmarshal([]byte(body), &limited) != nil || len(body) > bound || !limited.Truncated || len(limited.Changes) == 0 || len(limited.Changes) >= 200 {
		t.Fatalf("bounded status=%d len=%d truncated=%v changes=%d", status, len(body), limited.Truncated, len(limited.Changes))
	}
	for index, change := range limited.Changes {
		if change.Path != whole.Changes[index].Path {
			t.Fatalf("truncated prefix differs at %d: %s vs %s", index, change.Path, whole.Changes[index].Path)
		}
	}
	// A bound smaller than the envelope cannot be honoured: unavailable, nothing audited.
	before := len(auditReads(ctx, t, pool))
	if status, body := valuesServer(t, pool, 40)(owner, path, nil); status != 503 || strings.Contains(body, `"changes"`) {
		t.Fatalf("tiny bound status=%d body=%.200s", status, body)
	}
	if len(auditReads(ctx, t, pool)) != before {
		t.Fatal("a read that returned nothing was audited")
	}
}

// Test-local mirror of the wire contract, so the OpenAPI document and the Go
// types cannot drift apart silently.
func TestMDMBuilderDiffValuesOpenAPIMatchesGoContract(t *testing.T) {
	t.Parallel()
	document := newOpenAPITestDocument()
	addMDMBuilderDiffValuesOpenAPI(document)
	get := document["paths"].(map[string]any)[mdmBuilderDiffValuesPath].(map[string]any)["get"].(map[string]any)
	responses := get["responses"].(map[string]any)
	statuses := []string{}
	for status := range responses {
		statuses = append(statuses, status)
	}
	sort.Strings(statuses)
	if want := []string{"200", "400", "401", "403", "404", "503"}; !reflect.DeepEqual(statuses, want) {
		t.Errorf("statuses = %v, want %v", statuses, want)
	}
	if !strings.Contains(get["description"].(string), "fresh native Owner or Admin") {
		t.Error("description does not name the fresh native Owner or Admin authority")
	}
	schemaValue := responses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	documented := func(value map[string]any) []string {
		names := []string{}
		for name := range value["properties"].(map[string]any) {
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	jsonNames := func(value any) []string {
		names := []string{}
		kind := reflect.TypeOf(value)
		for index := 0; index < kind.NumField(); index++ {
			field := kind.Field(index)
			if field.Anonymous {
				for inner := 0; inner < field.Type.NumField(); inner++ {
					name, _, _ := strings.Cut(field.Type.Field(inner).Tag.Get("json"), ",")
					names = append(names, name)
				}
				continue
			}
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	items := schemaValue["properties"].(map[string]any)["changes"].(map[string]any)["items"].(map[string]any)
	if got, want := documented(schemaValue), jsonNames(builderread.ValueDiff{}); !reflect.DeepEqual(got, want) {
		t.Errorf("diff members %v differ from Go contract %v", got, want)
	}
	if got, want := documented(items), jsonNames(builderread.ValueChange{}); !reflect.DeepEqual(got, want) {
		t.Errorf("change members %v differ from Go contract %v", got, want)
	}
}

// An exact authorised revision may be older than the Library's bounded list.
// Its comparison uses the stored file identity, and each values read is audited.
func TestMDMProfileDiffValuesCompareRetainedRevisionsOutsideHistoryPage(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	admin := seedDeclarationsReader(ctx, t, h, 1, "admin")
	operator := seedDeclarationsReader(ctx, t, h, 2, "operator")
	read := valuesServer(t, pool, 0)
	const identifier = "com.example.history-wifi"
	now := time.Now().UTC()
	insert := func(scope string, order int, label, password string) string {
		t.Helper()
		id := uuid.New()
		raw := []byte(`<plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string>
			<key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.wifi.managed</string>
			<key>SSID_STR</key><string>` + label + `</string><key>Password</key><string>` + password + `</string></dict></array></dict></plist>`)
		_, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,created_at)
			VALUES($1,$2,$3,$4,sha256($4),ARRAY['com.apple.wifi.managed'],'raw_upload',$5)`,
			id, scope, uuid.New(), raw, now.Add(time.Duration(order)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return id.String()
	}
	first := insert(identifier, 0, "Original network", oldWifiCanary)
	var latest string
	for i := 1; i <= builderread.MaximumRevisions; i++ {
		latest = insert(identifier, i, fmt.Sprintf("Network %d", i), newWifiCanary)
	}
	foreign := insert("com.example.different-profile", 0, "Foreign network", newWifiCanary)
	revisions := "/api/v1/mdm/builder/profiles/" + latest + "/revisions"
	status, body := read(owner, revisions, nil)
	var history builderread.ProfileRevisions
	if status != http.StatusOK || json.Unmarshal([]byte(body), &history) != nil || history.Status != "partial" || strings.Contains(body, first) {
		t.Fatalf("expected the oldest revision to fall outside the bounded page, HTTP %d", status)
	}
	t.Run("older profile page includes the exact retained revision", func(t *testing.T) {
		anchor := history.Revisions[len(history.Revisions)-1].ID
		status, older := read(owner, revisions, func(r *http.Request) {
			r.URL.RawQuery = url.Values{"beforeRevisionId": {anchor}}.Encode()
		})
		var next builderread.ProfileRevisions
		if status != http.StatusOK || json.Unmarshal([]byte(older), &next) != nil ||
			next.Status != "complete" || next.Profile.ID != latest || len(next.Revisions) != 1 || next.Revisions[0].ID != first {
			t.Fatalf("older profile page HTTP %d, want one retained revision", status)
		}
	})
	comparison := revisions + "/" + first + "/diff/" + latest
	if status, _ := read(operator, comparison+"/values", nil); status != http.StatusForbidden {
		t.Fatalf("operator values response = %d, want 403", status)
	}
	if status, _ := read(owner, revisions+"/"+foreign+"/diff/"+latest+"/values", nil); status != http.StatusNotFound {
		t.Fatalf("foreign revision response = %d, want 404", status)
	}
	for _, reader := range []mountedSyncIdentity{owner, admin} {
		status, body := read(reader, comparison+"/values", nil)
		var diff builderread.ProfileDiff
		if status != http.StatusOK || json.Unmarshal([]byte(body), &diff) != nil {
			t.Errorf("retained profile values response = %d, want 200", status)
			continue
		}
		if diff.From.ID != first || diff.To.ID != latest || diff.ProfileID != latest || strings.Contains(body, oldWifiCanary) || strings.Contains(body, newWifiCanary) {
			t.Error("incorrect revision identity or protected value exposed")
		}
		visible, masked := false, false
		for _, change := range diff.Changes {
			switch change.Path {
			case "com.apple.wifi.managed.SSID_STR":
				visible = !change.Masked && string(change.From) == `"Original network"`
			case "com.apple.wifi.managed.Password":
				masked = change.Masked && string(change.From) == "null" && string(change.To) == "null"
			}
		}
		if !visible || !masked {
			t.Errorf("safe setting visible=%t, protected setting masked=%t", visible, masked)
		}
	}
	var events int
	err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1 AND subject_id=$2
		AND actor_user_id IN ($3,$4) AND data=jsonb_build_object('schemaVersion',1,'fromRevisionId',$5::text,'toRevisionId',$6::text)`,
		string(audit.MDMProfileRevisionValuesRead), latest, owner.session.UserID, admin.session.UserID, first, latest).Scan(&events)
	if err != nil || events != 2 {
		t.Errorf("exact value-free audit events=%d, want 2: %v", events, err)
	}
}

func TestMDMDeclarationHistoryPagesPreserveOrdinalsAndMembership(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	read := valuesServer(t, pool, 0)
	id, first, _, foreign := seedValueDeclaration(ctx, t, pool)
	_, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,created_at)
		SELECT gen_random_uuid(), $1, jsonb_build_object('fixtureSequence', sequence),
			clock_timestamp()+sequence*interval '1 minute' FROM generate_series(1,$2::int) sequence`, id, builderread.MaximumRevisions)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mdm/builder/declarations/" + id + "/revisions"
	page := func(anchor string) (int, builderread.Revisions) {
		t.Helper()
		code, body := read(owner, path, func(r *http.Request) {
			if anchor != "" {
				r.URL.RawQuery = url.Values{"beforeRevisionId": {anchor}}.Encode()
			}
		})
		var result builderread.Revisions
		if code == http.StatusOK && json.Unmarshal([]byte(body), &result) != nil {
			t.Fatalf("unreadable history page HTTP %d", code)
		}
		if strings.Contains(body, oldWifiCanary) || strings.Contains(body, identicalCanary) || strings.Contains(body, newWifiCanary) {
			t.Fatal("history page exposed a configured value")
		}
		return code, result
	}
	code, latest := page("")
	if code != http.StatusOK || latest.Status != "partial" || len(latest.Revisions) != builderread.MaximumRevisions {
		t.Fatalf("latest declaration page HTTP %d, rows %d", code, len(latest.Revisions))
	}
	anchor := latest.Revisions[len(latest.Revisions)-1]
	code, earlier := page(anchor.ID)
	if code != http.StatusOK || earlier.Status != "complete" || len(earlier.Revisions) != 2 ||
		earlier.Revisions[0].Ordinal != anchor.Ordinal-1 || earlier.Revisions[1].Ordinal != 1 || earlier.Revisions[1].ID != first {
		t.Errorf("older declaration page HTTP %d, want the two oldest revisions with unchanged ordinals", code)
	}
	if code, _ := page(foreign); code != http.StatusNotFound {
		t.Errorf("foreign page anchor HTTP %d, want 404", code)
	}
}
