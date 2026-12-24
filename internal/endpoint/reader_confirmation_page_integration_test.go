package endpoint_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// The wire shape, decoded apart from the service types, so the contract is
// what the console reads.
type confirmationQueueWire struct {
	Items                  []json.RawMessage `json:"items"`
	NextCursor             *string           `json:"nextCursor"`
	ReaderChoices          []json.RawMessage `json:"readerChoices"`
	NextConfirmationCursor *string           `json:"nextConfirmationCursor"`
	NextChoiceCursor       *string           `json:"nextChoiceCursor"`
	ReaderConfirmations    []struct {
		Claim      string `json:"claim"`
		Occurrence string `json:"occurrence"`
	} `json:"readerConfirmations"`
}

func confirmationQueueRead(t *testing.T, f *preauthorizedEnrollmentFixture, pageItems uint64, query url.Values, want int) (confirmationQueueWire, map[string]json.RawMessage) {
	t.Helper()
	const origin = "https://control.example.test"
	router := chi.NewRouter()
	if err := httpapi.MountEnrollmentClaimQueueRoutes(router, httpapi.EnrollmentClaimQueueRoutesConfig{Sessions: readerBrowser{f.session}, Reads: httpapi.NewEnrollmentClaimQueueService(f.harness.ApplicationPool(), pageItems), ExpectedOrigin: origin, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/device-enrollment/claims"
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	r := httptest.NewRequest(http.MethodGet, origin+path, nil)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	r.Header.Set("X-CSRF-Token", csrf)
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("GET %s: got %d, want %d", path, w.Code, want)
	}
	var page confirmationQueueWire
	var keys map[string]json.RawMessage
	if want == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &keys); err != nil {
			t.Fatal(err)
		}
	}
	return page, keys
}

// More confirmed matches than one page must not ride on every pending-claim
// page: they page on their own cursor, newest first, each exactly once.
func TestReaderConfirmationsPageApartFromClaims(t *testing.T) {
	t.Parallel()
	f := newPreauthorizedEnrollmentFixture(t)
	ctx := t.Context()
	pool, admin := f.harness.ApplicationPool(), f.harness.AdminPool()
	seeded := byte(0)
	claim := func(status string, age int) string {
		t.Helper()
		id := uuid.NewString()
		seeded++
		public := append([]byte{0x04}, bytes.Repeat([]byte{seeded}, 64)...)
		if _, err := pool.Exec(ctx, `INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,endpoint_update_variant,device_identity_custody,status,key_possession_verified_at,created_at,expires_at)
 VALUES($1,gen_random_uuid(),gen_random_uuid(),sha256(uuid_send(gen_random_uuid())),sha256(uuid_send($1)),$2,sha256($2::bytea),'Paged fixture','test','system-keychain-root-helper/v1',$3,now(),now()-make_interval(mins=>$4),now()+interval '1 hour')`, id, public, status, age+1); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const pageItems = 2
	var newestFirst []string
	for age := range 3 {
		id, occurrence := claim("approved", age), uuid.NewString()
		if _, err := admin.Exec(ctx, `INSERT INTO device_reader_occurrences(id) VALUES($1)`, occurrence); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, `INSERT INTO device_enrollment_approvals(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint,reader_occurrence_id,reader_actor_session_id)
 VALUES(gen_random_uuid(),$1,$2,'approved',now()-make_interval(mins=>$4),sha256(uuid_send($1)),sha256('paged'::bytea),$3,$5)`, id, f.session.UserID, occurrence, age+1, f.session.ID); err != nil {
			t.Fatal(err)
		}
		newestFirst = append(newestFirst, occurrence)
	}
	for age := range 3 {
		claim("proof_verified", age)
	}

	first, _ := confirmationQueueRead(t, f, pageItems, nil, http.StatusOK)
	if len(first.Items) != pageItems || first.NextCursor == nil {
		t.Fatalf("first claim page: %d items, next %v", len(first.Items), first.NextCursor)
	}
	if len(first.ReaderConfirmations) != pageItems || first.NextConfirmationCursor == nil || *first.NextConfirmationCursor == "" {
		t.Fatalf("confirmations not paged apart from claims: got %d confirmations on the first page, want %d and a confirmation cursor", len(first.ReaderConfirmations), pageItems)
	}

	more, keys := confirmationQueueRead(t, f, pageItems, url.Values{"cursor": {*first.NextCursor}}, http.StatusOK)
	if len(more.Items) != 1 || more.NextCursor != nil {
		t.Fatalf("second claim page: %d items", len(more.Items))
	}
	for _, key := range []string{"readerConfirmations", "readerChoices", "nextConfirmationCursor"} {
		if _, ok := keys[key]; ok {
			t.Fatalf("claim page carried %s", key)
		}
	}

	rest, keys := confirmationQueueRead(t, f, pageItems, url.Values{"confirmationCursor": {*first.NextConfirmationCursor}}, http.StatusOK)
	if len(rest.Items) != 0 || rest.NextCursor != nil || rest.NextConfirmationCursor != nil {
		t.Fatalf("confirmation page carried claims or another cursor: %d items", len(rest.Items))
	}
	if _, ok := keys["readerChoices"]; ok {
		t.Fatal("confirmation page carried reader choices")
	}
	var seen []string
	for _, page := range [][]string{{first.ReaderConfirmations[0].Occurrence, first.ReaderConfirmations[1].Occurrence}, occurrencesOf(rest)} {
		seen = append(seen, page...)
	}
	if len(seen) != len(newestFirst) {
		t.Fatalf("confirmations seen %v, want %v", seen, newestFirst)
	}
	for index := range seen {
		if seen[index] != newestFirst[index] {
			t.Fatalf("confirmations seen %v, want newest first %v", seen, newestFirst)
		}
	}

	for _, query := range []url.Values{
		{"confirmationCursor": {*first.NextConfirmationCursor}, "cursor": {*first.NextCursor}},
		{"confirmationCursor": {*first.NextConfirmationCursor}, "search": {"Paged"}},
		{"confirmationCursor": {"not-a-cursor"}},
	} {
		confirmationQueueRead(t, f, pageItems, query, http.StatusBadRequest)
	}
}

func occurrencesOf(page confirmationQueueWire) []string {
	var out []string
	for _, row := range page.ReaderConfirmations {
		out = append(out, row.Occurrence)
	}
	return out
}

// More eligible Macs than one page must not fill the first queue page: the
// suggestions page on their own cursor, each exactly once.
func TestReaderChoicesPageApartFromClaims(t *testing.T) {
	t.Parallel()
	f := newPreauthorizedEnrollmentFixture(t)
	ctx := t.Context()
	pool := f.harness.ApplicationPool()
	one := func(sql string, args ...any) {
		t.Helper()
		tag, err := pool.Exec(ctx, sql, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture: %s %v %v", sql, tag, err)
		}
	}
	const pageItems = 2
	for index := range 3 {
		seedReaderInstallationAt(t, one, f.session.UserID, uuid.New(), uuid.New(), index)
	}
	first, _ := confirmationQueueRead(t, f, pageItems, nil, http.StatusOK)
	if len(first.ReaderChoices) != pageItems || first.NextChoiceCursor == nil || *first.NextChoiceCursor == "" {
		t.Fatalf("choices not paged apart from claims: got %d choices on the first page, want %d and a choice cursor", len(first.ReaderChoices), pageItems)
	}
	rest, keys := confirmationQueueRead(t, f, pageItems, url.Values{"choiceCursor": {*first.NextChoiceCursor}}, http.StatusOK)
	if len(rest.ReaderChoices) != 1 || len(rest.Items) != 0 || rest.NextCursor != nil || rest.NextChoiceCursor != nil {
		t.Fatalf("choice page: %d choices, %d items", len(rest.ReaderChoices), len(rest.Items))
	}
	for _, key := range []string{"readerConfirmations", "nextConfirmationCursor"} {
		if _, ok := keys[key]; ok {
			t.Fatalf("choice page carried %s", key)
		}
	}
	seen := map[string]bool{}
	for _, raw := range append(first.ReaderChoices, rest.ReaderChoices...) {
		var choice struct {
			Selection string `json:"selection"`
		}
		if err := json.Unmarshal(raw, &choice); err != nil || seen[choice.Selection] {
			t.Fatalf("choice repeated or unreadable: %v", err)
		}
		seen[choice.Selection] = true
	}
	for _, query := range []url.Values{
		{"choiceCursor": {*first.NextChoiceCursor}, "search": {"Paged"}},
		{"choiceCursor": {*first.NextChoiceCursor}, "confirmationCursor": {*first.NextChoiceCursor}},
		{"choiceCursor": {"not-a-cursor"}},
	} {
		confirmationQueueRead(t, f, pageItems, query, http.StatusBadRequest)
	}
}
