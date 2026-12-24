package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// An operator can bind a reviewed catalogue title without assigning it to a
// device. Binding and audit changes are visible through the mounted catalogue.
func TestMDMPackageCataloguePatcherLabelBinding(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	const items = "/api/v1/mdm/package-catalogue/items"
	const binding = "/patcher-label"
	const firstLabel = `"fixture-tool"`
	const secondLabel = `"fixture-tool-next"`
	const nullLabel = "null"
	checkStatus := func(t *testing.T, response *httptest.ResponseRecorder, want int) {
		t.Helper()
		if response.Code != want {
			t.Fatalf("HTTP = %d %s, want %d", response.Code, response.Body.String(), want)
		}
	}
	post := func(t *testing.T, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := f.do(f.author(path), http.MethodPost, path, "application/json", []byte(body), nil)
		checkStatus(t, r, want)
		return r
	}
	bind := func(t *testing.T, path, value string, want int) *httptest.ResponseRecorder {
		t.Helper()
		return post(t, path+binding, `{"patcherLabel":`+value+`}`, want)
	}
	create := func(suffix string) string {
		t.Helper()
		r := post(t, items, `{"displayName":"Fixture `+suffix+`","installerIdentifier":"com.example.fixture.`+suffix+`.pkg","publisherTeamId":"`+flatpkgtest.DefaultTeam+`","targetBundleIdentifier":"com.example.fixture.`+suffix+`","targetVersionField":"CFBundleShortVersionString"}`, http.StatusCreated)
		return decodeBody[pkgcatalogue.Item](t, r).ID
	}
	assertBinding := func(t *testing.T, item map[string]json.RawMessage, id, want string) {
		t.Helper()
		if string(item["id"]) != `"`+id+`"` || string(item["patcherLabel"]) != want {
			t.Fatalf("item %s patcherLabel = %s, want %s for %s", item["id"], item["patcherLabel"], want, id)
		}
	}
	read := func(t *testing.T, id, want string) {
		t.Helper()
		r := f.do(f.auditor, http.MethodGet, items+"/"+id, "", nil, nil)
		checkStatus(t, r, http.StatusOK)
		detail := decodeBody[struct {
			Item map[string]json.RawMessage `json:"item"`
		}](t, r)
		assertBinding(t, detail.Item, id, want)
	}
	checkError := func(t *testing.T, r *httptest.ResponseRecorder, code string) {
		t.Helper()
		if got := decodeBody[struct {
			Error string `json:"error"`
		}](t, r).Error; got != code {
			t.Fatalf("error = %q, want %q", got, code)
		}
	}

	item, other := create("first"), create("second")
	path, otherPath := items+"/"+item, items+"/"+other
	checkError(t, bind(t, path, firstLabel, http.StatusConflict), "delivery-route")
	post(t, path+"/delivery-route", `{"deliveryRoute":"patcher"}`, http.StatusOK)
	post(t, otherPath+"/delivery-route", `{"deliveryRoute":"patcher"}`, http.StatusOK)
	for _, body := range []string{
		`{}`, `{"patcherLabel":true}`, `{"patcherLabel":"","extra":1}`,
		`{"patcherLabel":""}`, `{"patcherLabel":"fixture tool"}`,
		`{"patcherLabel":"appautopatch"}`, `{"patcherLabel":"thirdpartypatcher"}`,
	} {
		post(t, path+binding, body, http.StatusBadRequest)
	}
	const request = `{"patcherLabel":` + firstLabel + `}`
	checkStatus(t, f.do(f.auditor, http.MethodPost, path+binding, "application/json", []byte(request), nil), http.StatusForbidden)
	checkStatus(t, f.do(f.operator, http.MethodPost, path+binding, "application/json", []byte(request), func(r *http.Request) {
		r.Header.Del("X-CSRF-Token")
	}), http.StatusUnauthorized)

	for range 2 {
		bound := bind(t, path, firstLabel, http.StatusOK)
		if bound.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("binding response cache control = %q", bound.Header().Get("Cache-Control"))
		}
		assertBinding(t, decodeBody[map[string]json.RawMessage](t, bound), item, firstLabel)
	}
	read(t, item, firstLabel)
	bind(t, otherPath, firstLabel, http.StatusConflict)
	read(t, other, nullLabel)
	bound := bind(t, path, secondLabel, http.StatusOK)
	assertBinding(t, decodeBody[map[string]json.RawMessage](t, bound), item, secondLabel)

	r := f.do(f.auditor, http.MethodGet, "/api/v1/mdm/package-catalogue", "", nil, nil)
	checkStatus(t, r, http.StatusOK)
	list := decodeBody[struct {
		Items []map[string]json.RawMessage `json:"items"`
	}](t, r)
	matches := 0
	for _, row := range list.Items {
		if string(row["id"]) == `"`+item+`"` {
			assertBinding(t, row, item, secondLabel)
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("catalogue returned %d instances of the bound title, want one", matches)
	}

	pool := f.h.MigrationPool()
	digest := profileRemovalHTTPDigest("brewmdm.session-token/v1", f.operator.token)
	var user, session uuid.UUID
	if err := pool.QueryRow(f.ctx, `SELECT user_id, id FROM sessions WHERE token_digest=$1`, digest[:]).Scan(&user, &session); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if tag, err := pool.Exec(f.ctx, query, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("seed synthetic claim fixture with %s: %s (%v)", query, tag, err)
		}
	}
	// Seed the published profile and enrolment claim to exercise the refusal.
	// The writer under test created the actual catalogue label.
	channel, enrolment, claim := "catalogue-label-"+uuid.NewString(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
 VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised)
 VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, enrolment, channel)
	exec(`INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
 VALUES(1,'4.1.0','{}',$1,$2,clock_timestamp())`, user, session)
	exec(`INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at)
 VALUES(1,1,'4.1.0',$3,$1,$2,clock_timestamp())`, user, session, []byte("fixture profile"))
	exec(`INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,state,claimed_at)
 SELECT $1,e.id,$2,d.authentication_generation,gen_random_uuid(),1,'4.1.0','fixture-tool-next','update','active',clock_timestamp()
 FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id) WHERE e.id=$3`, claim, item, enrolment)
	checkError(t, bind(t, path, firstLabel, http.StatusConflict), "delivery-route-held")
	exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=clock_timestamp() WHERE id=$1`, claim)
	checkError(t, bind(t, path, nullLabel, http.StatusConflict), "delivery-route-held")
	read(t, item, secondLabel)
	exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='released',released_at=clock_timestamp(),release_reason='enrolment-reset' WHERE id=$1`, claim)

	post(t, path+"/delivery-route", `{"deliveryRoute":"command"}`, http.StatusOK)
	read(t, item, secondLabel)
	cleared := bind(t, path, nullLabel, http.StatusOK)
	assertBinding(t, decodeBody[map[string]json.RawMessage](t, cleared), item, nullLabel)
	read(t, item, nullLabel)

	var auditCount, assignments, commands, claims int
	if err := pool.QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.patcher-label-changed'),
 (SELECT count(*) FROM third_party_patcher_rollout_assignments),
 (SELECT count(*) FROM mdm_enrolment_queue),
 (SELECT count(*) FROM third_party_patcher_enrolment_title_claims)`).Scan(&auditCount, &assignments, &commands, &claims); err != nil {
		t.Fatal(err)
	}
	if auditCount != 3 || assignments != 0 || commands != 0 || claims != 1 {
		t.Fatalf("binding produced %d audit events, %d rollout assignments, %d commands, %d claims, want 3, 0, 0, 1", auditCount, assignments, commands, claims)
	}
	for _, step := range []struct{ from, to any }{
		{nil, "fixture-tool"},
		{"fixture-tool", "fixture-tool-next"},
		{"fixture-tool-next", nil},
	} {
		var matches int
		if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events
 WHERE event_type='mdm.package-catalogue.patcher-label-changed' AND actor_user_id=$1 AND subject_id=$2
 AND data=jsonb_build_object('schemaVersion',1,'itemId',$2::uuid,'sessionId',$3::uuid,
   'previousPatcherLabel',$4::text,'patcherLabel',$5::text)`, user, item, session, step.from, step.to).Scan(&matches); err != nil || matches != 1 {
			t.Fatalf("transition %v to %v has %d exact audit facts attributed to the operator session (%v)", step.from, step.to, matches, err)
		}
	}
}
