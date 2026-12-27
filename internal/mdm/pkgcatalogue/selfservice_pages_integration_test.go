package pkgcatalogue_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

func TestSelfServiceCatalogueLimitsVisibleOffersNotCandidates(t *testing.T) {
	t.Parallel()
	f := newVendorFixture(t)
	f.first = f.admitApproved(t, nil)
	left := 1
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	const pageItems = int(catalogueprotocol.CatalogueV1ManagedPageSizeMaximum)
	e, other := f.mac(t, 8191), f.mac(t, 8191)
	token, device := f.silentMac(t, e)
	group := f.groupOf(t, e)
	otherStaff := staff
	otherStaff.UID++

	// The first two candidate pages have no visible items for staff: odd items
	// have no source and even items have a direct or group assignment. After
	// them come a history-only item and more than a full page of new offers.
	var items, revisions, offers []uuid.UUID
	for i := 1; i <= 3*pageItems+2; i++ {
		items = append(items, uuid.MustParse(fmt.Sprintf("10000000-0000-4000-8000-%012d", i)))
		revisions = append(revisions, uuid.MustParse(fmt.Sprintf("20000000-0000-4000-8000-%012d", i)))
		offers = append(offers, uuid.MustParse(fmt.Sprintf("30000000-0000-4000-8000-%012d", i)))
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_package_catalogue_items (id, display_name, installer_identifier, publisher_team_id, target_bundle_identifier, target_version_field, created_by_user_id, created_at)
SELECT seed.id, CASE WHEN pos = cardinality($1::uuid[]) THEN 'Offer %_ Fixture'
 WHEN pos = cardinality($1::uuid[]) - 1 THEN 'Offer other Fixture' ELSE 'Offer ' || pos END,
 'test.installer.' || pos, publisher_team_id, 'test.bundle.' || pos, target_version_field, created_by_user_id, created_at
FROM unnest($1::uuid[]) WITH ORDINALITY AS seed(id, pos) CROSS JOIN mdm_package_catalogue_items WHERE mdm_package_catalogue_items.id = $2`, []any{items, f.item}},
		{`INSERT INTO mdm_package_catalogue_revisions (id, item_id, revision_number, package_sha256, package_size, installer_version, target_version,
 signer_team_id, signer_common_name, signer_leaf_sha256, toc_checksum, verification_policy_version, verifier_version,
 verified_at, admitted_by_user_id, admitted_at, approved_by_user_id, approved_at, source_url)
SELECT seed.revision, seed.item, 1, package_sha256, package_size, installer_version, target_version,
 signer_team_id, signer_common_name, signer_leaf_sha256, toc_checksum, verification_policy_version, verifier_version,
 verified_at, admitted_by_user_id, admitted_at, approved_by_user_id, approved_at,
 CASE WHEN pos % 2 = 0 OR pos > $4::int THEN 'https://packages.example.test/tool-1.2.3.pkg' END
FROM unnest($1::uuid[], $2::uuid[]) WITH ORDINALITY AS seed(revision, item, pos)
CROSS JOIN mdm_package_catalogue_revisions WHERE mdm_package_catalogue_revisions.id = $3`, []any{revisions, items, f.first.ID, 2*pageItems + 1}},
		{`INSERT INTO mdm_self_service_offers (id, source, item_id, group_id, version_policy, revision_id, approval, created_by_user_id, created_at)
SELECT id, 'signed-package', item, $4, 'fixed', revision, 'required', $5, clock_timestamp()
FROM unnest($1::uuid[], $2::uuid[], $3::uuid[]) AS seed(id, item, revision)`, []any{offers, items, revisions, group, f.owner.UserID}},
		{`INSERT INTO mdm_package_catalogue_assignments (id, item_id, target_kind, enrolment_id, group_id, version_policy, created_by_user_id, created_at)
SELECT gen_random_uuid(), item, CASE WHEN pos % 4 = 0 THEN 'group' ELSE 'enrolment' END,
 CASE WHEN pos % 4 <> 0 THEN $2::uuid END, CASE WHEN pos % 4 = 0 THEN $3::uuid END, 'follow-approved', $4, clock_timestamp()
FROM unnest($1::uuid[]) WITH ORDINALITY AS seed(item, pos) WHERE pos % 2 = 0`, []any{items[:2*pageItems], e, group, f.owner.UserID}},
		{`INSERT INTO mdm_package_catalogue_assignments (id, item_id, target_kind, enrolment_id, version_policy, created_by_user_id, created_at)
VALUES (gen_random_uuid(), $1, 'enrolment', $2, 'follow-approved', $3, clock_timestamp()),
       (gen_random_uuid(), $4, 'enrolment', $5, 'follow-approved', $3, clock_timestamp())`, []any{items[2*pageItems], e, f.owner.UserID, items[2*pageItems+1], other}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	history := func(index int, user pkgcatalogue.DeviceLocalUser) string {
		t.Helper()
		id := uuid.New()
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_self_service_requests (id, source, item_id, offer_id, revision_id, target_version,
 device_id, enrolment_id, requester_local_uid, requester_audit_session_id, approval, requested_at)
VALUES ($1, 'signed-package', $2, $3, $4, '1.2.3', $5, $6, $7, $8, 'required', clock_timestamp())`,
			id, items[index], offers[index], revisions[index], device, e, int64(user.UID), user.AuditSessionID); err != nil { // #nosec G115 -- fixture local UIDs are small.
			t.Fatal(err)
		}
		return id.String()
	}
	otherRequest := history(0, otherStaff)
	staffRequest := history(2*pageItems, staff)

	assertPage := func(user pkgcatalogue.DeviceLocalUser, first int, request string) {
		t.Helper()
		got, err := f.service.DeviceSelfServiceCatalogue(f.ctx, token, pkgcatalogue.DeviceCatalogueQuery{SchemaVersion: 1, LocalUser: user})
		if err != nil || len(got.Items) != pageItems {
			t.Fatalf("UID %d lists %d items, want %d: %v", user.UID, len(got.Items), pageItems, err)
		}
		for i, entry := range got.Items {
			index := 2*pageItems + i
			if i == 0 {
				index = first
				if entry.Request == nil || entry.Request.ID != request || entry.Request.LocalUID != user.UID {
					t.Fatalf("UID %d: first entry request = %+v, want %s", user.UID, entry.Request, request)
				}
			} else if entry.Request != nil {
				t.Fatalf("UID %d: unexpected request on item %s: %+v", user.UID, entry.ItemID, entry.Request)
			}
			if entry.ItemID != items[index].String() || entry.OfferID != offers[index].String() || entry.RevisionID != revisions[index].String() {
				t.Fatalf("UID %d: entry %d = %+v, want item %s, offer %s, revision %s", user.UID, i, entry, items[index], offers[index], revisions[index])
			}
		}
	}
	assertPage(staff, 2*pageItems, staffRequest)
	assertPage(otherStaff, 0, otherRequest)

	// Exercise the mounted transport with the same SQL fixture. Search can
	// reach a title beyond the first visible page and does not expand % or _.
	router := f.managedCatalogueRouter(t)
	search := "  oFfEr  "
	query := catalogueprotocol.ManagedCatalogueQueryRequestV1{
		SchemaVersion: catalogueprotocol.CatalogueV1FormatVersion,
		LocalUser:     catalogueprotocol.CatalogueLocalMacOSUserV1{Kind: "local-macos-user", UID: staff.UID, AuditSessionID: staff.AuditSessionID},
		Search:        &search,
	}
	read := func(body catalogueprotocol.ManagedCatalogueQueryRequestV1) catalogueprotocol.ManagedCatalogueQueryResponseV1 {
		t.Helper()
		response := sendManagedCatalogue(t, router, managedQueryRoute, selfServiceFixtureSecret(device), body, "")
		var page catalogueprotocol.ManagedCatalogueQueryResponseV1
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || page.Items == nil {
			t.Fatalf("catalogue = %d %s", response.Code, response.Body)
		}
		return page
	}
	first := read(query)
	if len(first.Items) != pageItems || first.NextCursor == nil || uint64(len(*first.NextCursor)) != catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes {
		t.Fatalf("first page: %d rows, cursor %v", len(first.Items), first.NextCursor)
	}
	for i, item := range first.Items {
		if item.ItemID != items[2*pageItems+i].String() {
			t.Fatalf("first page item %d = %s", i, item.ItemID)
		}
	}
	if summary := first.Items[0].Request; summary == nil || summary.ID != staffRequest || first.Items[0].RequestAvailable {
		t.Fatalf("history-only item: %+v", first.Items[0])
	}
	literal := "  %_ fIXture  "
	literalQuery := query
	literalQuery.Search = &literal
	if page := read(literalQuery); len(page.Items) != 1 || page.Items[0].ItemID != items[len(items)-1].String() || page.NextCursor != nil {
		t.Fatalf("literal search failed to reach the later title only: %+v", page)
	}
	query.Cursor = first.NextCursor
	trimmed := strings.TrimSpace(search)
	query.Search = &trimmed
	second := read(query)
	if len(second.Items) != 2 || second.Items[0].ItemID != items[3*pageItems].String() || second.Items[1].ItemID != items[3*pageItems+1].String() ||
		!second.Items[0].RequestAvailable || second.NextCursor != nil {
		t.Fatalf("continuation = %+v", second)
	}

	// Invalid encoding, tampered MAC and every wrong scope return the same
	// error, not a fresh browse or the source user's request history.
	malformed, changed := query, query
	bad := "not-a-cursor"
	malformed.Cursor = &bad
	encoded := *query.Cursor
	lastMACChar := len(encoded) - 2 // Keep the trailing padding bits and the payload intact.
	char := "A"
	if encoded[lastMACChar] == 'A' {
		char = "B"
	}
	tampered := encoded[:lastMACChar] + char + encoded[lastMACChar+1:]
	changed.Cursor = &tampered
	wrongSearch, wrongUser, wrongSession := query, query, query
	wrongSearch.Search = &literal
	wrongUser.LocalUser.UID = otherStaff.UID
	wrongSession.LocalUser.AuditSessionID++
	otherMAC := f.mac(t, 8191)
	_, otherDevice := f.silentMac(t, otherMAC)
	assertRejected := func(body any, who uuid.UUID) {
		t.Helper()
		response := sendManagedCatalogue(t, router, managedQueryRoute, selfServiceFixtureSecret(who), body, "")
		var failure map[string]json.RawMessage
		if response.Code != http.StatusBadRequest || json.Unmarshal(response.Body.Bytes(), &failure) != nil ||
			string(failure["error"]) != `"invalid-request"` || len(failure) != 4 || failure["requestId"] == nil || failure["cause"] == nil || string(failure["retryable"]) != "false" {
			t.Fatalf("cursor refusal exposed data or differed from schema failure: %d %s", response.Code, response.Body)
		}
	}
	for _, wrong := range []catalogueprotocol.ManagedCatalogueQueryRequestV1{malformed, changed, wrongSearch, wrongUser, wrongSession} {
		assertRejected(wrong, device)
	}
	assertRejected(query, otherDevice)

	// #2901: a cursor is scoped to its schema version and its v2 category. The
	// same browse in v2 pages the same items, but neither version's cursor
	// continues the other, nor a v2 cursor another category.
	v2Query := func(cursor *string, category string) map[string]any {
		body := map[string]any{"schemaVersion": 2, "localUser": managedLocalUser(staff.UID, staff.AuditSessionID), "search": trimmed}
		if cursor != nil {
			body["cursor"] = *cursor
		}
		if category != "" {
			body["category"] = category
		}
		return body
	}
	readV2 := func(body map[string]any) catalogueprotocol.ManagedCatalogueQueryResponseV2 {
		t.Helper()
		response := sendManagedCatalogue(t, router, managedQueryRoute, selfServiceFixtureSecret(device), body, "")
		var page catalogueprotocol.ManagedCatalogueQueryResponseV2
		decoder := json.NewDecoder(response.Body)
		decoder.DisallowUnknownFields()
		if response.Code != http.StatusOK || decoder.Decode(&page) != nil || page.SchemaVersion != 2 || page.Items == nil {
			t.Fatalf("v2 catalogue = %d", response.Code)
		}
		return page
	}
	v2First := readV2(v2Query(nil, ""))
	if len(v2First.Items) != len(first.Items) || v2First.NextCursor == nil || *v2First.NextCursor == *first.NextCursor {
		t.Fatalf("v2 first page: %d rows, cursor %v", len(v2First.Items), v2First.NextCursor)
	}
	for i, item := range v2First.Items {
		if item.ItemID != first.Items[i].ItemID {
			t.Fatalf("v2 first page item %d = %s, v1 had %s", i, item.ItemID, first.Items[i].ItemID)
		}
	}
	if v2Second := readV2(v2Query(v2First.NextCursor, "")); len(v2Second.Items) != len(second.Items) || v2Second.Items[0].ItemID != second.Items[0].ItemID || v2Second.NextCursor != nil {
		t.Fatalf("v2 continuation = %+v", v2Second)
	}
	v1WithV2Cursor := query
	v1WithV2Cursor.Cursor = v2First.NextCursor
	for _, wrong := range []any{v2Query(query.Cursor, ""), v2Query(v2First.NextCursor, "Design"), v1WithV2Cursor} {
		assertRejected(wrong, device)
	}

	// Removing the anchor does not break seeking; removing a later offer does
	// remove it from the next page. Exactly one full page has no next cursor.
	withdraw := func(ids ...uuid.UUID) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_self_service_offers SET withdrawn_at = clock_timestamp(), withdrawn_by_user_id = $2 WHERE id = ANY($1)`, ids, f.owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	withdraw(offers[3*pageItems-1], offers[3*pageItems+1])
	if page := read(query); len(page.Items) != 1 || page.Items[0].ItemID != items[3*pageItems].String() || page.NextCursor != nil {
		t.Fatalf("continuation after withdrawal = %+v", page)
	}
	plain := query
	plain.Cursor = nil
	if page := read(plain); len(page.Items) != pageItems || page.NextCursor != nil {
		t.Fatalf("exact page: %d rows, cursor %v", len(page.Items), page.NextCursor)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_agent_device_correlations SET device_channel_id = (SELECT device_channel_id FROM mdm_enrolments WHERE id = $2) WHERE agent_device_id = $1`, device, other); err != nil {
		t.Fatal(err)
	}
	assertRejected(query, device)
}

// recordRequests records n requests of one Mac under the offer, seven to a
// microsecond so that pages end among equal times, from at onwards.
func (f deliveryFixture) recordRequests(t *testing.T, offer pkgcatalogue.Offer, deviceID, e uuid.UUID, n int, at time.Time, approval string, rejected bool) []string {
	t.Helper()
	rows, err := f.h.MigrationPool().Query(f.ctx, `INSERT INTO mdm_self_service_requests(id,source,item_id,offer_id,revision_id,target_version,device_id,enrolment_id,
 requester_local_uid,requester_audit_session_id,approval,requested_at,decision,decided_by_user_id,decided_at,rejection_reason)
SELECT gen_random_uuid(),'signed-package',$1,$2,$3,'1.2.3',$4,$5,501,100017,$6,q.at,
 CASE WHEN $8 THEN 'rejected' END,CASE WHEN $8 THEN $9::uuid END,CASE WHEN $8 THEN q.at END,CASE WHEN $8 THEN 'no' END
FROM (SELECT $7::timestamptz + (i/7) * interval '1 microsecond' AS at FROM generate_series(1,$10::int) AS i) q RETURNING id::text`,
		f.item, offer.ID, f.first.ID, deviceID, e, approval, at, rejected, f.owner.UserID, n)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil || len(ids) != n {
		t.Fatalf("recorded %d of %d requests: %v", len(ids), n, err)
	}
	return ids
}

func (f deliveryFixture) requestPage(t *testing.T, cursor string) pkgcatalogue.SelfServiceRequests {
	t.Helper()
	page, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{}, cursor)
	if err != nil {
		t.Fatalf("page at %q: %v", cursor, err)
	}
	return page
}

func requestIDs(requests []pkgcatalogue.SelfServiceRequest) []string {
	ids := make([]string, 0, len(requests))
	for _, request := range requests {
		ids = append(ids, request.ID)
	}
	return ids
}

// Every request still awaiting approval is reached and can be decided, however
// many newer requests the fleet has made, and before any request that needs no
// decision. The order holds while requests are made and decided between pages.
func TestSelfServiceOldPendingRequestsStayReachable(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pageItems := int(limits.PageItems) // #nosec G115 -- a small published bound.
	first, busy := f.mac(t, 8191), f.mac(t, 8191)
	token, _ := f.agentMac(t, first)
	_, busyDevice := f.agentMac(t, busy)
	offer := f.offer(t, f.groupOf(t, first, busy), pkgcatalogue.ApprovalRequired)
	old, _ := f.submit(t, token, offer, "the oldest request")

	// All in the past, so that they can be decided.
	after := old.RequestedAt.Add(time.Microsecond)
	pending := f.recordRequests(t, offer, busyDevice, busy, 2*pageItems+5, after, pkgcatalogue.ApprovalRequired, false)
	settled := f.recordRequests(t, offer, busyDevice, busy, pageItems, after.Add(30*time.Microsecond), pkgcatalogue.ApprovalRequired, true)
	// Needs no decision, so it is not in the queue although nothing decided it.
	settled = append(settled, f.recordRequests(t, offer, busyDevice, busy, 3, after.Add(60*time.Microsecond), pkgcatalogue.ApprovalNotRequired, false)...)
	want := len(pending) + 1 + len(settled)

	walked := []pkgcatalogue.SelfServiceRequest{}
	pages, cursor := 0, ""
	var late []string
	var decided string
	for {
		page := f.requestPage(t, cursor)
		if again := f.requestPage(t, cursor); cursor != "" && !slices.Equal(requestIDs(again.Items), requestIDs(page.Items)) {
			t.Fatalf("page %d is not stable", pages)
		}
		if len(page.Items) > pageItems || (page.NextCursor != nil && len(page.Items) != pageItems) {
			t.Fatalf("page %d holds %d of %d requests with next %v", pages, len(page.Items), pageItems, page.NextCursor)
		}
		walked = append(walked, page.Items...)
		pages++
		if pages == 1 {
			// Between the first two pages newer requests arrive, and one on the
			// first page and one on a later page are decided.
			late = f.recordRequests(t, offer, busyDevice, busy, 10, after.Add(90*time.Microsecond), pkgcatalogue.ApprovalRequired, false)
			decided = page.Items[pageItems-1].ID // the request the cursor names
			later := ""
			for _, id := range pending {
				if !slices.Contains(requestIDs(page.Items), id) {
					later = id
					break
				}
			}
			for _, id := range []string{decided, later} {
				if _, err := f.service.RejectSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(id), "not now"); err != nil {
					t.Fatal(err)
				}
			}
		}
		if page.NextCursor == nil {
			break
		}
		if pages > 10 {
			t.Fatal("the list does not end")
		}
		cursor = *page.NextCursor
	}
	ids := requestIDs(walked)
	seen := map[string]int{}
	for _, id := range ids {
		seen[id]++
	}
	for _, id := range slices.Concat(pending, []string{old.ID}, settled) {
		want := 1
		if id == decided {
			want = 2 // once pending, once decided after it was read
		}
		if seen[id] != want {
			t.Fatalf("request %s was read %d times, want %d (walked %d in %d pages)", id, seen[id], want, len(ids), pages)
		}
	}
	for _, id := range late {
		if seen[id] != 0 {
			t.Fatalf("newer request %s moved into a later page", id)
		}
	}
	if len(ids) != want+1 {
		t.Fatalf("walked %d requests, want %d", len(ids), want+1)
	}
	inQueue := true
	for index, request := range walked {
		awaiting := request.State == pkgcatalogue.RequestAwaitingApproval
		if awaiting && !inQueue {
			t.Fatalf("request %d awaits approval after one that does not", index)
		}
		if index > 0 && awaiting == inQueue && request.RequestedAt.After(walked[index-1].RequestedAt) {
			t.Fatalf("request %d is newer than the one before it", index)
		}
		inQueue = awaiting
	}
	if page := f.requestPage(t, ""); !slices.Contains(late, page.Items[0].ID) {
		t.Fatalf("a fresh read starts at %+v, want the newest request", page.Items[0])
	}
	if approved, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(old.ID)); err != nil || approved.State != pkgcatalogue.RequestQueued {
		t.Fatalf("deciding the oldest request = %+v: %v", approved, err)
	}
}

// A cursor only continues the list it came from: any other value is refused, and
// it carries no authority.
func TestSelfServiceRequestCursorIsRefusedUnlessTheListGaveIt(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pageItems := int(limits.PageItems) // #nosec G115 -- a small published bound.
	e := f.mac(t, 8191)
	_, deviceID := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	at := time.Now().UTC().Truncate(time.Second)
	f.recordRequests(t, offer, deviceID, e, pageItems+1, at, pkgcatalogue.ApprovalRequired, false)
	f.recordRequests(t, offer, deviceID, e, pageItems, at, pkgcatalogue.ApprovalRequired, true)
	pendingCursor := f.requestPage(t, "").NextCursor
	if pendingCursor == nil {
		t.Fatal("no cursor past the first page")
	}
	settledCursor := f.requestPage(t, *pendingCursor).NextCursor
	if settledCursor == nil {
		t.Fatal("no cursor past the second page")
	}
	type place struct {
		Pending     bool   `json:"pending"`
		RequestedAt string `json:"requestedAt"`
		ID          string `json:"id"`
	}
	decode := func(cursor string) place {
		raw, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			t.Fatal(err)
		}
		var out place
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	pending, settled := decode(*pendingCursor), decode(*settledCursor)
	if encode(pending) != *pendingCursor || !pending.Pending || settled.Pending {
		t.Fatalf("cursors are %+v and %+v", pending, settled)
	}
	changed := func(from place, change func(*place)) string { change(&from); return encode(from) }
	for name, cursor := range map[string]string{
		"not a cursor":            "next",
		"an id":                   pending.ID,
		"padded":                  *pendingCursor + "=",
		"trailing bytes":          base64.RawURLEncoding.EncodeToString([]byte(encodeJSON(t, pending) + " ")),
		"an unknown field":        encode(map[string]any{"pending": true, "requestedAt": pending.RequestedAt, "id": pending.ID, "deviceId": deviceID}),
		"a missing field":         encode(map[string]any{"requestedAt": pending.RequestedAt, "id": pending.ID}),
		"null":                    base64.RawURLEncoding.EncodeToString([]byte("null")),
		"another request":         changed(pending, func(p *place) { p.ID = uuid.NewString() }),
		"an upper case id":        changed(pending, func(p *place) { p.ID = strings.ToUpper(p.ID) }),
		"another time":            changed(pending, func(p *place) { p.RequestedAt = at.Add(time.Hour).Format(time.RFC3339Nano) }),
		"a part of a microsecond": changed(pending, func(p *place) { p.RequestedAt = at.Add(time.Nanosecond).Format(time.RFC3339Nano) }),
		"another zone":            changed(pending, func(p *place) { p.RequestedAt = strings.Replace(p.RequestedAt, "Z", "+00:00", 1) }),
		"past the undecided":      changed(pending, func(p *place) { p.Pending = false }),
		"longer than published":   strings.Repeat("A", int(limits.CursorUTF8Bytes)+1), // #nosec G115 -- a small published bound.
	} {
		if page, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{}, cursor); !errors.Is(err, pkgcatalogue.ErrInvalid) || len(page.Items) != 0 {
			t.Errorf("%s = %d requests, %v; want ErrInvalid", name, len(page.Items), err)
		}
	}
	for _, cursor := range []string{*pendingCursor, *settledCursor} {
		if _, err := f.service.ReadSelfServiceRequests(f.ctx, auth.Session{UserID: f.auditor.UserID}, pkgcatalogue.SelfServiceRequestScope{}, cursor); !errors.Is(err, pkgcatalogue.ErrForbidden) {
			t.Errorf("a cursor without a session = %v, want ErrForbidden", err)
		}
	}
	if page := f.requestPage(t, *settledCursor); len(page.Items) != 1 || page.NextCursor != nil {
		t.Fatalf("the last page = %+v, want the last request", page)
	}
}

func encodeJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSelfServiceRequestListsPageWithLongSearch(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	enrolment := f.mac(t, 8191)
	search := strings.Repeat("m", 3072)
	nameQuery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, enrolment.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, enrolment, nameQuery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"DeviceName": "Studio " + search}})
	_, device := f.agentMac(t, enrolment)
	group := f.groupOf(t, enrolment)
	offer := f.offer(t, group, pkgcatalogue.ApprovalRequired)
	const requests = 110
	managed := f.recordRequests(t, offer, device, enrolment, requests, time.Now().UTC().Add(-time.Hour), pkgcatalogue.ApprovalRequired, false)

	unit, assignment := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-library','{}')`, unit)
	f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode)
 VALUES($1,$2,'1234567890','STDQ',$3,$4,now(),'optional')`, assignment, unit, group, f.owner.UserID)
	f.exec(t, `INSERT INTO mdm_licensed_self_service_requests(id,unit_id,adam_id,pricing_param,group_assignment_id,device_id,enrolment_id,authentication_generation,requester_local_uid,requester_audit_session_id,requested_at,closed_at)
 SELECT gen_random_uuid(),$1,'1234567890','STDQ',$2,$3,e.id,d.authentication_generation,501,1,now()-n*interval '1 minute',now()
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id), generate_series(1,$5::int) n WHERE e.id=$4`, unit, assignment, device, enrolment, requests)
	var licensed []string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT array_agg(id::text) FROM mdm_licensed_self_service_requests WHERE enrolment_id=$1`, enrolment).Scan(&licensed); err != nil {
		t.Fatal(err)
	}
	if len(licensed) != requests {
		t.Fatalf("seeded %d licensed requests, want %d", len(licensed), requests)
	}

	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
		Sessions: auth.NewStore(f.h.ApplicationPool()), Service: f.service, ExpectedOrigin: policyConsoleOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		ids  []string
	}{
		{"requests", managed},
		{"store-requests", licensed},
	} {
		t.Run(tc.path, func(t *testing.T) {
			get := f.catalogueCallAt(t, router, f.auditor.ID, "/api/v1/mdm/self-service/"+tc.path)
			query := url.Values{"search": {search}, "enrolmentId": {enrolment.String()}}
			type page struct {
				Items      []struct{ ID string }
				NextCursor string
			}
			var first page
			get(http.MethodGet, "?"+query.Encode(), "", http.StatusOK, &first)
			if len(first.Items) == 0 || first.NextCursor == "" {
				t.Fatal("long search did not return a first page with a continuation")
			}
			var got []string
			for current := first; ; {
				for _, item := range current.Items {
					got = append(got, item.ID)
				}
				if current.NextCursor == "" {
					break
				}
				if len(current.Items) == 0 || len(got) >= len(tc.ids) {
					t.Fatal("long search did not finish paging through its matches")
				}
				query.Set("cursor", current.NextCursor)
				current = page{}
				get(http.MethodGet, "?"+query.Encode(), "", http.StatusOK, &current)
			}
			slices.Sort(got)
			slices.Sort(tc.ids)
			if !slices.Equal(got, tc.ids) {
				t.Fatalf("long search returned %d rows, want the same %d IDs without gaps or duplicates", len(got), len(tc.ids))
			}

			// Each changed filter would still match these rows without the cursor.
			query.Set("cursor", first.NextCursor)
			query.Set("search", search[1:])
			get(http.MethodGet, "?"+query.Encode(), "", http.StatusBadRequest, nil)
			query.Set("search", search)
			if tc.path == "requests" {
				query.Set("state", pkgcatalogue.RequestStateFilterAwaitingApproval)
				get(http.MethodGet, "?"+query.Encode(), "", http.StatusBadRequest, nil)
				query.Del("state")
			}
			query.Del("enrolmentId")
			query.Set("deviceId", device.String())
			get(http.MethodGet, "?"+query.Encode(), "", http.StatusBadRequest, nil)
		})
	}
}

// Paging with a state filter or search returns every matching managed app
// request once, without duplicates or skipped rows across cursors, and
// resolves Mac display names from inventory.ReadEnrolmentDisplay.
func TestSelfServiceRequestsPagedFilterAndSearchReturnEveryMatchOnce(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pageItems := int(limits.PageItems) // #nosec G115 -- a small published bound.
	studio, logic, unnamed := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191)
	nameQuery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, studio.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, studio, nameQuery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"DeviceName": "Studio %_ Mac", "ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true}})
	_, studioDevice := f.agentMac(t, studio)
	_, logicDevice := f.agentMac(t, logic)
	_, unnamedDevice := f.agentMac(t, unnamed)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO device_logical_names(device_id,logical_name,updated_by_user_id) VALUES($1,'Logic Lab Mac',$2)`, logicDevice, f.owner.UserID); err != nil {
		t.Fatal(err)
	}

	group := f.groupOf(t, studio, logic, unnamed)
	studioOffer := f.offer(t, group, pkgcatalogue.ApprovalRequired)

	// Create a second catalogue item and offer so app name search separates the two items.
	otherItem, created, err := f.service.CreateItem(f.ctx, f.owner, pkgcatalogue.ItemInput{
		DisplayName:            "Special %_ Tool",
		InstallerIdentifier:    "test.special.installer",
		PublisherTeamID:        flatpkgtest.DefaultTeam,
		TargetBundleIdentifier: "test.special.bundle",
		TargetVersionField:     "CFBundleShortVersionString",
	})
	if err != nil || !created {
		t.Fatalf("create item = %v created=%t", err, created)
	}
	otherRev := uuid.New()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_package_catalogue_revisions (id, item_id, revision_number, package_sha256, package_size, installer_version, target_version,
 signer_team_id, signer_common_name, signer_leaf_sha256, toc_checksum, verification_policy_version, verifier_version,
 verified_at, admitted_by_user_id, admitted_at, approved_by_user_id, approved_at, source_url)
SELECT $1, $2, 1, package_sha256, package_size, installer_version, target_version,
 signer_team_id, signer_common_name, signer_leaf_sha256, toc_checksum, verification_policy_version, verifier_version,
 verified_at, admitted_by_user_id, admitted_at, approved_by_user_id, approved_at, 'https://packages.example.test/special-1.2.3.pkg'
FROM mdm_package_catalogue_revisions WHERE id = $3`, otherRev, uuid.MustParse(otherItem.ID), f.first.ID); err != nil {
		t.Fatal(err)
	}
	otherOffer, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, uuid.MustParse(otherItem.ID), pkgcatalogue.OfferInput{
		GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: otherRev.String(), Approval: pkgcatalogue.ApprovalRequired,
	})
	if err != nil {
		t.Fatal(err)
	}

	seedFor := func(itemID, offerID, revID string, dev, enrol uuid.UUID, n int, at time.Time, rejected bool) []string {
		t.Helper()
		rows, err := f.h.MigrationPool().Query(f.ctx, `INSERT INTO mdm_self_service_requests(id,source,item_id,offer_id,revision_id,target_version,device_id,enrolment_id,
 requester_local_uid,requester_audit_session_id,approval,requested_at,decision,decided_by_user_id,decided_at,rejection_reason)
SELECT gen_random_uuid(),'signed-package',$1,$2,$3,'1.2.3',$4,$5,501,100017,'required',q.at,
 CASE WHEN $7 THEN 'rejected' END,CASE WHEN $7 THEN $8::uuid END,CASE WHEN $7 THEN q.at END,CASE WHEN $7 THEN 'no' END
FROM (SELECT $6::timestamptz + (i/5) * interval '1 microsecond' AS at FROM generate_series(1,$9::int) AS i) q RETURNING id::text`,
			itemID, offerID, revID, dev, enrol, at, rejected, f.owner.UserID, n)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil || len(ids) != n {
			t.Fatalf("seeded %d/%d: %v", len(ids), n, err)
		}
		return ids
	}

	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	studioPending := seedFor(f.item.String(), studioOffer.ID, f.first.ID, studioDevice, studio, pageItems+15, base, false)
	studioRejected := seedFor(f.item.String(), studioOffer.ID, f.first.ID, studioDevice, studio, pageItems+10, base.Add(time.Minute), true)
	logicPending := seedFor(f.item.String(), studioOffer.ID, f.first.ID, logicDevice, logic, 12, base.Add(2*time.Minute), false)
	unnamedSpecialPending := seedFor(otherItem.ID, otherOffer.ID, otherRev.String(), unnamedDevice, unnamed, pageItems+5, base.Add(3*time.Minute), false)
	unnamedSpecialRejected := seedFor(otherItem.ID, otherOffer.ID, otherRev.String(), unnamedDevice, unnamed, pageItems+7, base.Add(4*time.Minute), true)

	collectAll := func(scope pkgcatalogue.SelfServiceRequestScope) []pkgcatalogue.SelfServiceRequest {
		t.Helper()
		var all []pkgcatalogue.SelfServiceRequest
		seen := map[string]int{}
		cursor := ""
		for range 20 {
			page, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, scope, cursor)
			if err != nil {
				t.Fatalf("scope %+v cursor %q: %v", scope, cursor, err)
			}
			for _, item := range page.Items {
				seen[item.ID]++
				if seen[item.ID] > 1 {
					t.Fatalf("duplicate request %s across pages for %+v", item.ID, scope)
				}
				all = append(all, item)
			}
			if page.NextCursor == nil {
				return all
			}
			cursor = *page.NextCursor
		}
		t.Fatalf("pagination did not end for %+v", scope)
		return nil
	}

	assertExactSet := func(name string, got []pkgcatalogue.SelfServiceRequest, wantIDs []string) {
		t.Helper()
		gotIDs := requestIDs(got)
		slices.Sort(gotIDs)
		sortedWant := slices.Clone(wantIDs)
		slices.Sort(sortedWant)
		if !slices.Equal(gotIDs, sortedWant) {
			t.Fatalf("%s: got %d IDs, want %d", name, len(gotIDs), len(sortedWant))
		}
	}

	// 1. State filter: awaiting-approval vs other across pages.
	pendingAll := collectAll(pkgcatalogue.SelfServiceRequestScope{State: pkgcatalogue.RequestStateFilterAwaitingApproval})
	assertExactSet("awaiting-approval", pendingAll, slices.Concat(studioPending, logicPending, unnamedSpecialPending))
	for _, item := range pendingAll {
		if item.State != pkgcatalogue.RequestAwaitingApproval {
			t.Fatalf("awaiting-approval filter returned state %q", item.State)
		}
	}
	otherAll := collectAll(pkgcatalogue.SelfServiceRequestScope{State: pkgcatalogue.RequestStateFilterOther})
	assertExactSet("other", otherAll, slices.Concat(studioRejected, unnamedSpecialRejected))
	for _, item := range otherAll {
		if item.State == pkgcatalogue.RequestAwaitingApproval {
			t.Fatalf("other filter returned awaiting-approval row")
		}
	}

	// 2. Search by Mac DeviceName (with literal %_) across pages, plus combined with State.
	studioAll := collectAll(pkgcatalogue.SelfServiceRequestScope{Search: "  %_ mac "})
	assertExactSet("search studio", studioAll, slices.Concat(studioPending, studioRejected))
	for _, item := range studioAll {
		if item.DeviceDisplayName == nil || *item.DeviceDisplayName != "Studio %_ Mac" {
			t.Fatalf("studio DeviceDisplayName = %v", item.DeviceDisplayName)
		}
	}
	studioPendingOnly := collectAll(pkgcatalogue.SelfServiceRequestScope{Search: "%_ mac", State: pkgcatalogue.RequestStateFilterAwaitingApproval})
	assertExactSet("search studio awaiting-approval", studioPendingOnly, studioPending)

	// 3. Search by Mac LogicalName.
	logicAll := collectAll(pkgcatalogue.SelfServiceRequestScope{Search: "logic lab"})
	assertExactSet("search logical", logicAll, logicPending)
	if *logicAll[0].DeviceDisplayName != "Logic Lab Mac" {
		t.Fatalf("logic DeviceDisplayName = %v", logicAll[0].DeviceDisplayName)
	}

	// 4. Search by app name (with literal %_) across pages, verifying unknown Mac display name is nil.
	specialAll := collectAll(pkgcatalogue.SelfServiceRequestScope{Search: "special %_"})
	assertExactSet("search app", specialAll, slices.Concat(unnamedSpecialPending, unnamedSpecialRejected))
	for _, item := range specialAll {
		if item.DeviceDisplayName != nil {
			t.Fatalf("unnamed Mac DeviceDisplayName = %v, want nil", item.DeviceDisplayName)
		}
	}

	// 5. Cursors cannot cross between different filters or searches, and invalid state is refused.
	firstPending, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{State: pkgcatalogue.RequestStateFilterAwaitingApproval}, "")
	if err != nil || firstPending.NextCursor == nil {
		t.Fatalf("firstPending = %+v, %v", firstPending, err)
	}
	for _, badScope := range []pkgcatalogue.SelfServiceRequestScope{
		{State: pkgcatalogue.RequestStateFilterOther},
		{},
		{State: pkgcatalogue.RequestStateFilterAwaitingApproval, Search: "special"},
	} {
		if _, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, badScope, *firstPending.NextCursor); !errors.Is(err, pkgcatalogue.ErrInvalid) {
			t.Errorf("cursor crossed to %+v = %v, want ErrInvalid", badScope, err)
		}
	}
	if _, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{State: "queued"}, ""); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("invalid state = %v, want ErrInvalid", err)
	}
}
