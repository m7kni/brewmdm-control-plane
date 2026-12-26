package fleetbrewfilesuite

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
)

// #1573: a full-access agent credential has its issuing Owner's authority, so it can
// offer a package without approval, recorded as that use. A credential whose issuer
// lost the authority is refused, and nothing is written.
func TestAgentGrantOffersWithoutApprovalAsItsOwner(t *testing.T) {
	t.Parallel()
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: flatpkgtest.DefaultTeam})
	if err != nil {
		t.Fatal(err)
	}
	var service *pkgcatalogue.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		var err error
		if service, err = pkgcatalogue.NewService(kit.pool); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		// #nosec G302 -- a directory needs its search bit; the store refuses group or world write.
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		store, err := pkgcatalogue.NewStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		if err := service.EnableAdmission(store, authority.Policy(flatpkgtest.DefaultTeam)); err != nil {
			t.Fatal(err)
		}
		config.MDMPackageCatalogue = &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
	})
	send := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+kit.grant.Secret)
		return kit.serve(r)
	}
	created := send("/api/v1/mdm/package-catalogue/items", `{"displayName":"Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"`+flatpkgtest.DefaultTeam+`","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create item = %d %s", created.Code, created.Body)
	}
	var item pkgcatalogue.Item
	kit.decode(created, &item)
	group := uuid.New()
	tx, err := kit.pool.Begin(kit.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(kit.ctx) }()
	for _, statement := range []string{
		`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) SELECT $1,'Self-service',1,user_id,clock_timestamp(),clock_timestamp() FROM access_assignments WHERE role='owner' LIMIT 1`,
		`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT $1,1,'Self-service',decode(repeat('00',32),'hex'),user_id,clock_timestamp() FROM access_assignments WHERE role='owner' LIMIT 1`,
	} {
		if _, err := tx.Exec(kit.ctx, statement, group); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(kit.ctx); err != nil {
		t.Fatal(err)
	}
	raw := (&k1CatEnv{kit: kit, authority: authority}).build(t, &k1CatSide{installer: "com.example.tool.pkg", bundle: "com.example.tool"}, "1.2.3")
	revision, _, err := service.AdmitRevision(kit.ctx, kit.owner, uuid.MustParse(item.ID), bytes.NewReader(raw), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ApproveRevision(kit.ctx, kit.owner, uuid.MustParse(item.ID), uuid.MustParse(revision.ID), sha256.Sum256(raw)); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/self-service-offers"
	body := `{"groupId":"` + group.String() + `","versionPolicy":"fixed","revisionId":"` + revision.ID + `","approval":"not-required"}`
	before := kit.snapshot("mdm_self_service_offers")
	for _, lost := range kit.lostOwnerGrants() {
		if w := kit.bearer(lost.Secret, http.MethodPost, path, body, ""); w.Code != http.StatusForbidden {
			t.Fatalf("offer by a grant whose issuer lost the Owner role = %d %s; want 403", w.Code, w.Body)
		}
	}
	kit.unchanged(before)
	if w := send(path, body); w.Code != http.StatusCreated {
		t.Fatalf("agent offer without approval = %d %s; want 201", w.Code, w.Body)
	}
	if n := k1CatCount(t, kit, `SELECT count(*) FROM mdm_self_service_offers WHERE approval='not-required' AND created_by_agent_use_id=$1 AND created_by_session_id IS NULL`,
		kit.lastUse("POST /api/v1/mdm/package-catalogue/items/{itemId}/self-service-offers")); n != 1 {
		t.Fatalf("offers by the credential's use = %d, want 1", n)
	}
}

// Approving a request queues the install. A full-access agent credential has its
// issuing Owner's authority, so its approval installs any approved package the
// Owner's would, recorded as that use. A credential whose issuer lost that
// authority is refused as such, and nothing is written.
func TestAgentGrantApprovesASelfServiceRequestAsItsOwner(t *testing.T) {
	t.Parallel()
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: flatpkgtest.DefaultTeam})
	if err != nil {
		t.Fatal(err)
	}
	var service *pkgcatalogue.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		var err error
		if service, err = pkgcatalogue.NewService(kit.pool); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		// #nosec G302 -- a directory needs its search bit; the store refuses group or world write.
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		store, err := pkgcatalogue.NewStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		if err := service.EnableAdmission(store, authority.Policy(flatpkgtest.DefaultTeam)); err != nil {
			t.Fatal(err)
		}
		deliveries, err := appinstall.NewService(kit.pool, agentKitOrigin)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.EnableDelivery(deliveries, "https://packages.example.test", inventory.NewService(kit.pool)); err != nil {
			t.Fatal(err)
		}
		admission, err := quota.NewCatalogueRequestController(quota.CatalogueRequestPolicy{LocalUserMaximum: 10, LocalUserWindow: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.EnableSelfService(admission); err != nil {
			t.Fatal(err)
		}
		config.MDMPackageCatalogue = &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
	})
	e := &k1CatEnv{kit: kit, service: service, authority: authority, queue: command.NewPostgresQueue(kit.pool)}
	side := &k1CatSide{name: "Self-service tool", installer: "com.example.selfservice.pkg", bundle: "com.example.selfservice"}
	side.enrolment = e.mac(t)
	item, _, err := service.CreateItem(kit.ctx, kit.owner, pkgcatalogue.ItemInput{DisplayName: side.name, InstallerIdentifier: side.installer, PublisherTeamID: flatpkgtest.DefaultTeam,
		TargetBundleIdentifier: side.bundle, TargetVersionField: "CFBundleShortVersionString"})
	if err != nil {
		t.Fatal(err)
	}
	raw := e.build(t, side, "1.2.3")
	digest := sha256.Sum256(raw)
	revision, _, err := service.AdmitRevision(kit.ctx, kit.owner, uuid.MustParse(item.ID), bytes.NewReader(raw), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ApproveRevision(kit.ctx, kit.owner, uuid.MustParse(item.ID), uuid.MustParse(revision.ID), digest); err != nil {
		t.Fatal(err)
	}

	// The Mac: an enrolled agent device with a session and one verified
	// correlation, in a group the item is offered to with approval.
	device, key, challenge, group := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	token := sha256.Sum256([]byte("self-service-session-" + device.String()))
	tx, err := kit.h.MigrationPool().Begin(kit.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(kit.ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'self-service mac','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, []any{device, kit.owner.UserID}},
		{`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,'key','active',clock_timestamp())`, []any{key, device}},
		{`INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
VALUES($1,$2,$3,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge, device, key}},
		{`INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES(gen_random_uuid(),$1,$2,$3,$4,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{device, key, challenge, token[:]}},
		{`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
SELECT gen_random_uuid(),device_channel_id,$2,'verified','verified','{}'::jsonb,$3,clock_timestamp() FROM mdm_enrolments WHERE id=$1`, []any{side.enrolment, device, token[:]}},
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Self-service',1,$2,clock_timestamp(),clock_timestamp())`, []any{group, kit.owner.UserID}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Self-service',$2,$3,clock_timestamp())`, []any{group, token[:], kit.owner.UserID}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, []any{group, side.enrolment}},
	} {
		if _, err := tx.Exec(kit.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(kit.ctx); err != nil {
		t.Fatal(err)
	}
	offer, _, err := service.SetSelfServiceOffer(kit.ctx, kit.owner, uuid.MustParse(item.ID), pkgcatalogue.OfferInput{GroupID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: revision.ID, Approval: pkgcatalogue.ApprovalRequired})
	if err != nil {
		t.Fatal(err)
	}
	request, created, err := service.SubmitSelfServiceRequest(kit.ctx, endpoint.SessionTokenDigest(token[:]), pkgcatalogue.DeviceRequestInput{ItemID: uuid.MustParse(item.ID),
		OfferID: uuid.MustParse(offer.ID), RevisionID: uuid.MustParse(revision.ID),
		LocalUser: pkgcatalogue.DeviceLocalUser{UID: 501, AuditSessionID: 100017}, IdempotencyDigest: digest[:], RequestFingerprint: token[:]})
	if err != nil || !created || request.State != pkgcatalogue.RequestAwaitingApproval {
		t.Fatalf("request = %+v created %v: %v", request, created, err)
	}

	// The request asked the Mac for the fresh answer a delivery needs.
	e.answerInventory(t, side.enrolment)

	// The grant pages the requests as its issuing Owner does, and a grant whose
	// issuer lost that role reads no page, with or without a cursor.
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `INSERT INTO mdm_self_service_requests(id,source,item_id,offer_id,revision_id,target_version,device_id,enrolment_id,
 requester_local_uid,requester_audit_session_id,approval,requested_at,decision,decided_by_user_id,decided_at,rejection_reason)
SELECT gen_random_uuid(),r.source,r.item_id,r.offer_id,r.revision_id,r.target_version,r.device_id,r.enrolment_id,r.requester_local_uid,
 r.requester_audit_session_id,r.approval,r.requested_at - interval '1 hour','rejected',$2,r.requested_at - interval '1 minute','no'
FROM mdm_self_service_requests r, generate_series(1,$3::int) WHERE r.id=$1`, request.ID, kit.owner.UserID, limits.PageItems); err != nil {
		t.Fatal(err)
	}
	list := "/api/v1/mdm/self-service/requests"
	var first, second pkgcatalogue.SelfServiceRequests
	kit.decode(kit.same("requests", http.MethodGet, list, list, "", "", "", http.StatusOK), &first)
	if len(first.Items) != int(limits.PageItems) || first.Items[0].ID != request.ID || first.NextCursor == nil { // #nosec G115 -- a small published bound.
		t.Fatalf("the agent's first page holds %d requests, next %v", len(first.Items), first.NextCursor)
	}
	next := list + "?cursor=" + *first.NextCursor
	kit.decode(kit.same("requests", http.MethodGet, next, next, "", "", "", http.StatusOK), &second)
	if len(second.Items) != 1 || second.NextCursor != nil {
		t.Fatalf("the agent's last page = %+v", second)
	}
	kit.same("a changed cursor", http.MethodGet, next+"A", next+"A", "", "", "", http.StatusBadRequest)
	for _, lost := range kit.lostOwnerGrants() {
		for _, path := range []string{list, next} {
			if w := kit.bearer(lost.Secret, http.MethodGet, path, "", ""); w.Code != http.StatusForbidden {
				t.Errorf("GET %s by a grant whose issuer lost the Owner role = %d, want 403", path, w.Code)
			}
		}
	}

	path := "/api/v1/mdm/self-service/requests/" + request.ID + "/approval"
	before := kit.snapshot("mdm_self_service_requests", "mdm_self_service_fulfilments", "mdm_enterprise_application_deliveries", "mdm_commands")
	for _, lost := range kit.lostOwnerGrants() {
		w := kit.bearer(lost.Secret, http.MethodPost, path, "{}", "")
		var refusal struct {
			Error string `json:"error"`
		}
		kit.decode(w, &refusal)
		if w.Code != http.StatusForbidden || refusal.Error != "forbidden" {
			t.Fatalf("approval by a grant whose issuer lost the Owner role = %d %s; want 403 forbidden", w.Code, w.Body)
		}
	}
	kit.unchanged(before)

	if w := kit.bearer(kit.grant.Secret, http.MethodPost, path, "{}", ""); w.Code != http.StatusOK {
		t.Fatalf("agent approval = %d %s; want 200", w.Code, w.Body)
	}
	if n := k1CatCount(t, kit, `SELECT count(*) FROM mdm_self_service_fulfilments f JOIN mdm_enterprise_application_deliveries d ON d.id=f.delivery_id WHERE f.request_id=$1 AND d.requested_by_agent_use_id=$2`,
		request.ID, kit.lastUse("POST /api/v1/mdm/self-service/requests/{requestId}/approval")); n != 1 {
		t.Fatalf("fulfilments by the approving use = %d, want 1", n)
	}

	// A conflict says why, in the words an administrator can act on.
	rejected := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/self-service/requests/"+request.ID+"/rejection", `{"reason":"no"}`, "")
	if rejected.Code != http.StatusConflict || !strings.Contains(rejected.Body.String(), `"cause":"This request was already approved."`) {
		t.Fatalf("rejecting an approved request = %d %s; want 409 with its reason", rejected.Code, rejected.Body)
	}
}
