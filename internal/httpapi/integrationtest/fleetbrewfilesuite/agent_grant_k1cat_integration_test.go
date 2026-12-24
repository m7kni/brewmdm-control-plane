package fleetbrewfilesuite

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/micromdm/plist"
)

const (
	k1CatItems      = "POST /api/v1/mdm/package-catalogue/items"
	k1CatRevisions  = k1CatItems + "/{itemId}/revisions"
	k1CatApproval   = k1CatRevisions + "/{revisionId}/approval"
	k1CatPromotion  = k1CatItems + "/{itemId}/promotion"
	k1CatAssign     = k1CatItems + "/{itemId}/assignments"
	k1CatWithdrawal = k1CatAssign + "/{assignmentId}/withdrawal"
	k1CatReconcile  = k1CatItems + "/{itemId}/reconciliation"
	k1CatBase       = "/api/v1/mdm/package-catalogue/items"
)

var k1CatTables = []string{"mdm_package_catalogue_items", "mdm_package_catalogue_revisions", "mdm_package_catalogue_promotions", "mdm_package_catalogue_assignments",
	"mdm_package_catalogue_delivery_attempts", "mdm_enterprise_application_deliveries", "mdm_commands", "audit_events", "api_agent_resource_effects", "api_agent_domain_events"}

// k1CatSide is one twin's catalogue item and what was recorded for it.
type k1CatSide struct {
	name, installer, bundle string
	item, revision, assign  string
	digest                  [sha256.Size]byte
	enrolment               uuid.UUID
}

type k1CatEnv struct {
	kit       *agentKit
	service   *pkgcatalogue.Service
	authority *flatpkgtest.Authority
	queue     *command.PostgresQueue
}

func (e *k1CatEnv) build(t *testing.T, side *k1CatSide, version string) []byte {
	t.Helper()
	p := flatpkgtest.Default()
	p.Identifier, p.BundleID, p.Version, p.ShortVersion, p.BundleVersion = side.installer, side.bundle, version, version, strings.ReplaceAll(version, ".", "")
	raw, _, err := e.authority.Build(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (e *k1CatEnv) itemBody(side *k1CatSide) string {
	return `{"displayName":"` + side.name + `","installerIdentifier":"` + side.installer + `","publisherTeamId":"` + flatpkgtest.DefaultTeam +
		`","targetBundleIdentifier":"` + side.bundle + `","targetVersionField":"CFBundleShortVersionString"}`
}

// upload sends a package as the browser Owner (empty secret) or a bearer.
func (e *k1CatEnv) upload(secret, path string, raw []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/octet-stream")
	if secret == "" {
		addBrowserSessionCredentials(r, e.kit.session, e.kit.csrf)
		r.Header.Set("Origin", agentKitOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	return e.kit.serve(r)
}

func (e *k1CatEnv) uploadTwins(t *testing.T, b, a *k1CatSide, version string) (pkgcatalogue.Revision, pkgcatalogue.Revision) {
	t.Helper()
	var rb, ra pkgcatalogue.Revision
	browser := e.upload("", k1CatBase+"/"+b.item+"/revisions", e.build(t, b, version))
	agent := e.upload(e.kit.grant.Secret, k1CatBase+"/"+a.item+"/revisions", e.build(t, a, version))
	if browser.Code != 201 || agent.Code != 201 {
		t.Fatalf("upload: browser %d %s, agent %d %s; want 201 each", browser.Code, browser.Body, agent.Code, agent.Body)
	}
	e.kit.decode(browser, &rb)
	e.kit.decode(agent, &ra)
	return rb, ra
}

// mac seeds one supervised macOS enrolment with every issued right.
func (e *k1CatEnv) mac(t *testing.T) uuid.UUID {
	t.Helper()
	kit := e.kit
	enrolment, channel := uuid.New(), "k1cat-mac-"+uuid.NewString()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, []any{enrolment, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{enrolment}},
	} {
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	delivery, err := inventory.NewService(kit.pool).Enqueue(kit.ctx, kit.owner, enrolment.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	e.answer(t, enrolment, delivery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true}})
	return enrolment
}

func (e *k1CatEnv) answer(t *testing.T, enrolment uuid.UUID, commandUUID string, body map[string]any) {
	t.Helper()
	kit := e.kit
	var state, channel string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, commandUUID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state == "queued" {
		reply, err := e.queue.ReportAndNext(kit.ctx, enrolment, command.Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != commandUUID {
			t.Fatalf("the Mac was sent %+v (%v) before %s", reply.Command, err, commandUUID)
		}
	}
	if err := kit.pool.QueryRow(kit.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	full := map[string]any{"CommandUUID": commandUUID, "Status": "Acknowledged", "UDID": channel}
	for key, value := range body {
		full[key] = value
	}
	raw, err := plist.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.queue.ReportAndNext(kit.ctx, enrolment, command.Result{Status: "Acknowledged", CommandUUID: commandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

// answerInventory answers the one open InstalledApplicationList query with no
// managed application installed.
func (e *k1CatEnv) answerInventory(t *testing.T, enrolment uuid.UUID) {
	t.Helper()
	var commandUUID string
	if err := e.kit.pool.QueryRow(e.kit.ctx, `SELECT c.command_uuid FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList' AND q.state IN ('queued','in_flight') ORDER BY q.queue_position LIMIT 1`, enrolment).Scan(&commandUUID); err != nil {
		t.Fatalf("no open inventory query: %v", err)
	}
	list := []any{map[string]any{"Identifier": "com.example.unrelated", "ShortVersion": "4.0", "Version": "40", "Installing": false}}
	e.answer(t, enrolment, commandUUID, map[string]any{"InstalledApplicationList": list})
}

func k1CatTwo(t *testing.T, e *k1CatEnv, name, _, browserPath, agentPath, browserBody, agentBody string, want int) *httptest.ResponseRecorder {
	t.Helper()
	return e.kit.same(name, "POST", browserPath, agentPath, browserBody, agentBody, "", want)
}

func k1CatDigest(raw [sha256.Size]byte) string { return hex.EncodeToString(raw[:]) }

// TestK1CatAgentGrantPackageCatalogue proves the seven package catalogue
// writes for an operations.create agent grant: the issuing Owner's browser
// and the agent get the same status and the agent's effect is recorded
// against its exact use; a grant revoked after admission is refused by the
// service's own recheck and then the route; a grant whose issuer was disabled
// or demoted is refused with nothing changed.
func TestK1CatAgentGrantPackageCatalogue(t *testing.T) {
	t.Parallel()
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: flatpkgtest.DefaultTeam})
	if err != nil {
		t.Fatal(err)
	}
	var service *pkgcatalogue.Service
	var apps *appinstall.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		var err error
		service, err = pkgcatalogue.NewService(kit.pool)
		if err != nil {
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
		apps, err = appinstall.NewService(kit.pool, agentKitOrigin)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.EnableDelivery(apps, "https://packages.example.test", inventory.NewService(kit.pool)); err != nil {
			t.Fatal(err)
		}
		config.MDMPackageCatalogue = &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
	})
	e := &k1CatEnv{kit: kit, service: service, authority: authority, queue: command.NewPostgresQueue(kit.pool)}
	b := &k1CatSide{name: "K1Cat browser", installer: "com.example.k1cat.browser.pkg", bundle: "com.example.k1cat.browser"}
	a := &k1CatSide{name: "K1Cat agent", installer: "com.example.k1cat.agent.pkg", bundle: "com.example.k1cat.agent"}
	b.enrolment, a.enrolment = e.mac(t), e.mac(t)

	// Create an item.
	var created pkgcatalogue.Item
	w := k1CatTwo(t, e, "create item", k1CatItems, k1CatBase, k1CatBase, e.itemBody(b), e.itemBody(a), 201)
	kit.decode(w, &created)
	a.item = created.ID
	b.item = func() string {
		var id string
		if err := kit.pool.QueryRow(kit.ctx, `SELECT id::text FROM mdm_package_catalogue_items WHERE installer_identifier=$1`, b.installer).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}()
	kit.attributed(k1CatItems, a.item)
	kit.domainEvent(k1CatItems, "mdm.package-catalogue.item-created", a.item)

	// Upload a revision: the same admission, signature and size checks apply.
	rb, ra := e.uploadTwins(t, b, a, "1.2.3")
	b.revision, a.revision = rb.ID, ra.ID
	b.digest, a.digest = [32]byte(mustK1CatHex(t, rb.PackageSHA256)), [32]byte(mustK1CatHex(t, ra.PackageSHA256))
	kit.attributed(k1CatRevisions, a.revision)
	kit.domainEvent(k1CatRevisions, "mdm.package-catalogue.revision-admitted", a.item)
	if n := k1CatCount(t, kit, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE admitted_by_user_id=$1`, kit.owner.UserID); n != 2 {
		t.Fatalf("revisions admitted by the issuing Owner = %d, want 2", n)
	}
	// An agent upload that is not a package is refused as for a browser.
	over := bytes.Repeat([]byte("x"), 64)
	if w := e.upload(kit.grant.Secret, k1CatBase+"/"+a.item+"/revisions", over); w.Code != 422 {
		t.Fatalf("an agent upload that is not a package = %d %s, want 422", w.Code, w.Body)
	}
	kit.domainEvent(k1CatRevisions, "mdm.package-catalogue.revision-refused", a.item)
	var refusedBy string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT data->>'agentCredentialId' FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND subject_id=$1`, a.item).Scan(&refusedBy); err != nil || refusedBy != kit.grant.Token.ID {
		t.Fatalf("refusal names credential %q (%v), want %s", refusedBy, err, kit.grant.Token.ID)
	}

	// Approve (an agent credential may approve and activate; it is recorded).
	k1CatTwo(t, e, "approve", k1CatApproval, k1CatBase+"/"+b.item+"/revisions/"+b.revision+"/approval", k1CatBase+"/"+a.item+"/revisions/"+a.revision+"/approval",
		`{"packageSha256":"`+k1CatDigest(b.digest)+`"}`, `{"packageSha256":"`+k1CatDigest(a.digest)+`"}`, 200)
	kit.attributed(k1CatApproval, a.revision)
	kit.domainEvent(k1CatApproval, "mdm.package-catalogue.revision-approved", a.item)

	// Promote.
	k1CatTwo(t, e, "promote", k1CatPromotion, k1CatBase+"/"+b.item+"/promotion", k1CatBase+"/"+a.item+"/promotion",
		`{"revisionId":"`+b.revision+`","packageSha256":"`+k1CatDigest(b.digest)+`"}`, `{"revisionId":"`+a.revision+`","packageSha256":"`+k1CatDigest(a.digest)+`"}`, 200)
	kit.attributed(k1CatPromotion, a.revision)
	kit.domainEvent(k1CatPromotion, "mdm.package-catalogue.revision-promoted", a.item)

	// Assign each item to its own enrolment, following approved releases.
	w = k1CatTwo(t, e, "assign", k1CatAssign, k1CatBase+"/"+b.item+"/assignments", k1CatBase+"/"+a.item+"/assignments",
		`{"targetKind":"enrolment","targetId":"`+b.enrolment.String()+`","versionPolicy":"follow-approved"}`, `{"targetKind":"enrolment","targetId":"`+a.enrolment.String()+`","versionPolicy":"follow-approved"}`, 201)
	var assignment pkgcatalogue.Assignment
	kit.decode(w, &assignment)
	a.assign = assignment.ID
	kit.attributed(k1CatAssign, a.assign)
	kit.domainEvent(k1CatAssign, "mdm.package-catalogue.assignment-set", a.item)
	if err := kit.pool.QueryRow(kit.ctx, `SELECT id::text FROM mdm_package_catalogue_assignments WHERE item_id=$1`, b.item).Scan(&b.assign); err != nil {
		t.Fatal(err)
	}

	// Reconcile: the first call asks each Mac for inventory, the second queues
	// the install once the Mac reports the package absent.
	k1CatTwo(t, e, "reconcile (inventory)", k1CatReconcile, k1CatBase+"/"+b.item+"/reconciliation", k1CatBase+"/"+a.item+"/reconciliation", "{}", "{}", 200)
	kit.attributed(k1CatReconcile, a.item)
	e.answerInventory(t, b.enrolment)
	e.answerInventory(t, a.enrolment)
	k1CatTwo(t, e, "reconcile (install)", k1CatReconcile, k1CatBase+"/"+b.item+"/reconciliation", k1CatBase+"/"+a.item+"/reconciliation", "{}", "{}", 200)
	kit.attributed(k1CatReconcile, a.item)
	kit.domainEvent(k1CatReconcile, "mdm.application.delivery-requested", "")
	use := kit.lastUse(k1CatReconcile)
	var attemptUse, attemptSession, deliveryUse *string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT d.agent_use_id::text, d.queued_by_session_id::text, e.requested_by_agent_use_id::text FROM mdm_package_catalogue_delivery_attempts d
 JOIN mdm_enterprise_application_deliveries e ON e.id=d.delivery_id WHERE d.item_id=$1`, a.item).Scan(&attemptUse, &attemptSession, &deliveryUse); err != nil {
		t.Fatal(err)
	}
	if attemptUse == nil || *attemptUse != use.String() || attemptSession != nil || deliveryUse == nil || *deliveryUse != use.String() {
		t.Fatalf("agent delivery attempt use=%v session=%v delivery use=%v, want use %s and no session", attemptUse, attemptSession, deliveryUse, use)
	}
	if err := kit.pool.QueryRow(kit.ctx, `SELECT agent_use_id::text, queued_by_session_id::text FROM mdm_package_catalogue_delivery_attempts WHERE item_id=$1`, b.item).Scan(&attemptUse, &attemptSession); err != nil || attemptUse != nil || attemptSession == nil || *attemptSession != kit.owner.ID {
		t.Fatalf("browser delivery attempt use=%v session=%v (%v), want the Owner session and no use", attemptUse, attemptSession, err)
	}
	var credential string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT data->>'agentCredentialId' FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id WHERE d.use_event_id=$1 AND e.event_type='mdm.application.delivery-requested'`, use).Scan(&credential); err != nil || credential != kit.grant.Token.ID {
		t.Fatalf("delivery audit names credential %q (%v), want %s", credential, err, kit.grant.Token.ID)
	}

	// Withdraw.
	k1CatTwo(t, e, "withdraw", k1CatWithdrawal, k1CatBase+"/"+b.item+"/assignments/"+b.assign+"/withdrawal", k1CatBase+"/"+a.item+"/assignments/"+a.assign+"/withdrawal", "{}", "{}", 200)
	kit.attributed(k1CatWithdrawal, a.assign)
	kit.domainEvent(k1CatWithdrawal, "mdm.package-catalogue.assignment-withdrawn", a.item)

	k1CatRefusals(t, e, a)
}

func mustK1CatHex(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != sha256.Size {
		t.Fatalf("digest %q: %v", text, err)
	}
	return raw
}

func k1CatCount(t *testing.T, kit *agentKit, query string, args ...any) int {
	t.Helper()
	var n int
	if err := kit.pool.QueryRow(kit.ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// k1CatCall is one route call with everything it needs to be valid.
type k1CatCall struct {
	route, path, body string
	raw               []byte
	run               func(context.Context, auth.Session) error
}

func (e *k1CatEnv) send(secret string, call k1CatCall) *httptest.ResponseRecorder {
	if call.raw != nil {
		return e.upload(secret, call.path, call.raw)
	}
	return e.kit.bearer(secret, "POST", call.path, call.body, "")
}

// k1CatRefusals proves a revoked grant and a grant that lost its issuer are
// refused for every route, with no row changed.
func k1CatRefusals(t *testing.T, e *k1CatEnv, a *k1CatSide) {
	t.Helper()
	kit := e.kit
	owner := kit.owner
	// Fresh state the calls can act on, made by the browser Owner.
	adminRevision := func(version string) (pkgcatalogue.Revision, [32]byte) {
		raw := e.build(t, a, version)
		revision, _, err := e.service.AdmitRevision(kit.ctx, owner, uuid.MustParse(a.item), bytes.NewReader(raw), -1, nil)
		if err != nil {
			t.Fatal(err)
		}
		return revision, sha256.Sum256(raw)
	}
	approved, approvedDigest := adminRevision("2.0.0")
	if _, err := e.service.ApproveRevision(kit.ctx, owner, uuid.MustParse(a.item), uuid.MustParse(approved.ID), approvedDigest); err != nil {
		t.Fatal(err)
	}
	pending, pendingDigest := adminRevision("2.1.0")
	live, _, err := e.service.SetAssignment(kit.ctx, owner, uuid.MustParse(a.item), pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: a.enrolment.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved})
	if err != nil {
		t.Fatal(err)
	}
	item := uuid.MustParse(a.item)
	newItem := pkgcatalogue.ItemInput{DisplayName: "K1Cat extra", InstallerIdentifier: "com.example.k1cat.extra.pkg", PublisherTeamID: flatpkgtest.DefaultTeam, TargetBundleIdentifier: "com.example.k1cat.extra", TargetVersionField: "CFBundleShortVersionString"}
	newItemBody := `{"displayName":"K1Cat extra","installerIdentifier":"com.example.k1cat.extra.pkg","publisherTeamId":"` + flatpkgtest.DefaultTeam + `","targetBundleIdentifier":"com.example.k1cat.extra","targetVersionField":"CFBundleShortVersionString"}`
	upload := e.build(t, a, "3.0.0")
	assignBody := `{"targetKind":"enrolment","targetId":"` + uuid.NewString() + `","versionPolicy":"follow-approved"}`
	calls := []k1CatCall{
		{route: k1CatItems, path: k1CatBase, body: newItemBody, run: func(ctx context.Context, s auth.Session) error {
			_, _, err := e.service.CreateItem(ctx, s, newItem)
			return err
		}},
		{route: k1CatRevisions, path: k1CatBase + "/" + a.item + "/revisions", raw: upload, run: func(ctx context.Context, s auth.Session) error {
			_, _, err := e.service.AdmitRevision(ctx, s, item, bytes.NewReader(upload), -1, nil)
			return err
		}},
		{route: k1CatApproval, path: k1CatBase + "/" + a.item + "/revisions/" + pending.ID + "/approval", body: `{"packageSha256":"` + k1CatDigest(pendingDigest) + `"}`, run: func(ctx context.Context, s auth.Session) error {
			_, err := e.service.ApproveRevision(ctx, s, item, uuid.MustParse(pending.ID), pendingDigest)
			return err
		}},
		{route: k1CatPromotion, path: k1CatBase + "/" + a.item + "/promotion", body: `{"revisionId":"` + approved.ID + `","packageSha256":"` + k1CatDigest(approvedDigest) + `"}`, run: func(ctx context.Context, s auth.Session) error {
			_, err := e.service.PromoteRevision(ctx, s, item, uuid.MustParse(approved.ID), approvedDigest)
			return err
		}},
		{route: k1CatAssign, path: k1CatBase + "/" + a.item + "/assignments", body: assignBody, run: func(ctx context.Context, s auth.Session) error {
			_, _, err := e.service.SetAssignment(ctx, s, item, pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: a.enrolment.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved})
			return err
		}},
		{route: k1CatWithdrawal, path: k1CatBase + "/" + a.item + "/assignments/" + live.ID + "/withdrawal", body: "{}", run: func(ctx context.Context, s auth.Session) error {
			_, err := e.service.WithdrawAssignment(ctx, s, item, uuid.MustParse(live.ID))
			return err
		}},
		{route: k1CatReconcile, path: k1CatBase + "/" + a.item + "/reconciliation", body: "{}", run: func(ctx context.Context, s auth.Session) error {
			_, err := e.service.Reconcile(ctx, s, item, "")
			return err
		}},
	}
	// A revoked grant: the same admitted use is refused by the service's own
	// in-transaction recheck, then the bearer is refused at the route.
	for _, call := range calls {
		kit.grant = kit.mint(owner)
		capability := authz.OperationsCreate
		switch call.route {
		case k1CatItems, k1CatRevisions, k1CatApproval, k1CatPromotion:
			capability = authz.SoftwareManage
		}
		ctx, session := kit.admit(call.route, capability)
		kit.revoke()
		before := kit.snapshot(k1CatTables...)
		if err := call.run(ctx, session); !errors.Is(err, pkgcatalogue.ErrForbidden) {
			t.Fatalf("%s: revoked grant at the service = %v, want forbidden", call.route, err)
		}
		kit.unchanged(before)
		if w := e.send(kit.grant.Secret, call); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: revoked grant at the route = %d %s, want 401", call.route, w.Code, w.Body)
		}
		kit.unchanged(before)
	}
	// A grant whose issuer was disabled or demoted is refused with no change.
	for _, lost := range kit.lostOwnerGrants() {
		for _, call := range calls {
			before := kit.snapshot(k1CatTables...)
			if w := e.send(lost.Secret, call); w.Code != http.StatusForbidden {
				t.Fatalf("%s: grant that lost its issuer = %d %s, want 403", call.route, w.Code, w.Body)
			}
			kit.unchanged(before)
		}
	}
}

type catalogueTestKey [16]byte

func (key catalogueTestKey) MDMDeliveryURLMACInTx(_ context.Context, _ pgx.Tx, binding []byte) ([sha256.Size]byte, error) {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(binding)
	return [sha256.Size]byte(mac.Sum(nil)), nil
}

func TestK1CatAgentInstallOnMac(t *testing.T) {
	t.Parallel()
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: flatpkgtest.DefaultTeam})
	if err != nil {
		t.Fatal(err)
	}
	var service *pkgcatalogue.Service
	var apps *appinstall.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		var err error
		service, err = pkgcatalogue.NewService(kit.pool)
		if err != nil {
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
		apps, err = appinstall.NewService(kit.pool, agentKitOrigin)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.EnableDelivery(apps, "https://packages.example.test", inventory.NewService(kit.pool)); err != nil {
			t.Fatal(err)
		}
		if err := service.EnableHostedDelivery("https://packages.example.test", catalogueTestKey(uuid.New())); err != nil {
			t.Fatal(err)
		}
		config.MDMPackageCatalogue = &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
	})
	e := &k1CatEnv{kit: kit, service: service, authority: authority, queue: command.NewPostgresQueue(kit.pool)}
	side := &k1CatSide{name: "K1Cat one-off", installer: "com.example.k1cat.install.pkg", bundle: "com.example.k1cat.install"}
	side.enrolment = e.mac(t)

	var item pkgcatalogue.Item
	w := kit.bearer(kit.grant.Secret, http.MethodPost, k1CatBase, e.itemBody(side), "")
	if w.Code != http.StatusCreated {
		t.Fatalf("create item = %d %s, want 201", w.Code, w.Body)
	}
	kit.decode(w, &item)
	side.item = item.ID
	if routeResp := kit.bearer(kit.grant.Secret, http.MethodPost, k1CatBase+"/"+side.item+"/delivery-route", `{"deliveryRoute":"command"}`, ""); routeResp.Code != http.StatusOK {
		t.Fatalf("set delivery route = %d %s, want 200", routeResp.Code, routeResp.Body)
	}
	raw := e.build(t, side, "1.0.0")
	digest := sha256.Sum256(raw)
	upload := e.upload(kit.grant.Secret, k1CatBase+"/"+side.item+"/revisions", raw)
	if upload.Code != http.StatusCreated {
		t.Fatalf("upload revision = %d %s, want 201", upload.Code, upload.Body)
	}
	var rev pkgcatalogue.Revision
	kit.decode(upload, &rev)
	if resp := kit.bearer(kit.grant.Secret, http.MethodPost, k1CatBase+"/"+side.item+"/revisions/"+rev.ID+"/approval", `{"packageSha256":"`+k1CatDigest(digest)+`"}`, ""); resp.Code != http.StatusOK {
		t.Fatalf("approve = %d %s, want 200", resp.Code, resp.Body)
	}
	if resp := kit.bearer(kit.grant.Secret, http.MethodPost, k1CatBase+"/"+side.item+"/promotion", `{"revisionId":"`+rev.ID+`","packageSha256":"`+k1CatDigest(digest)+`"}`, ""); resp.Code != http.StatusOK {
		t.Fatalf("promote = %d %s, want 200", resp.Code, resp.Body)
	}

	const installRoute = k1CatItems + "/{itemId}/install"
	installPath := k1CatBase + "/" + side.item + "/install"
	installBody := `{"enrolmentId":"` + side.enrolment.String() + `"}`
	installed := kit.bearer(kit.grant.Secret, http.MethodPost, installPath, installBody, "k1cat-agent-install-001")
	if installed.Code != http.StatusAccepted {
		t.Fatalf("agent install = %d %s, want 202", installed.Code, installed.Body)
	}
	var receipt appinstall.Delivery
	original := bytes.Clone(installed.Body.Bytes())
	kit.decode(installed, &receipt)
	use := kit.lastUse(installRoute)
	kit.attributed(installRoute, receipt.ID)
	kit.domainEvent(installRoute, "mdm.application.delivery-requested", "")
	var deliveryUse *string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT requested_by_agent_use_id::text FROM mdm_enterprise_application_deliveries WHERE id=$1`, receipt.ID).Scan(&deliveryUse); err != nil || deliveryUse == nil || *deliveryUse != use.String() {
		t.Fatalf("delivery use = %v (%v), want %s", deliveryUse, err, use)
	}
	if replay := kit.bearer(kit.grant.Secret, http.MethodPost, installPath, installBody, "k1cat-agent-install-001"); replay.Code != http.StatusAccepted || !bytes.Equal(replay.Body.Bytes(), original) {
		t.Fatalf("replay install = %d %s, want identical 202", replay.Code, replay.Body)
	}
	for _, lost := range kit.lostOwnerGrants() {
		if w := kit.bearer(lost.Secret, http.MethodPost, installPath, installBody, "k1cat-agent-lost-0001"); w.Code != http.StatusForbidden {
			t.Fatalf("lost owner install = %d %s, want 403", w.Code, w.Body)
		}
	}

	e.provePatcherHandover(t, side, rev, receipt)
}

func (e *k1CatEnv) provePatcherHandover(t *testing.T, side *k1CatSide, rev pkgcatalogue.Revision, delivery appinstall.Delivery) {
	t.Helper()
	kit := e.kit
	e.queue = e.queue.WithSecretMaterialiser(e.service)
	next, err := e.queue.ReportAndNext(kit.ctx, side.enrolment, command.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.UUID != delivery.CommandUUID {
		t.Fatalf("expected to dispatch the admitted one-off install: %+v (%v)", next.Command, err)
	}
	var body struct {
		CommandUUID string
		Command     struct{ RequestType, ManifestURL string }
	}
	if err := plist.Unmarshal(next.Body, &body); err != nil || body.CommandUUID != delivery.CommandUUID ||
		body.Command.RequestType != "InstallEnterpriseApplication" ||
		!strings.HasPrefix(body.Command.ManifestURL, "https://packages.example.test"+appinstall.HostedRoutePrefix+delivery.ID+"/") ||
		!strings.HasSuffix(body.Command.ManifestURL, "/manifest.plist") {
		t.Fatal("the admitted one-off did not carry its hosted install manifest")
	}

	const reserve = `{"deliveryRoute":"patcher"}`
	route := k1CatBase + "/" + side.item + "/delivery-route"
	work := []string{"mdm_enrolment_queue", "mdm_commands", "mdm_enterprise_application_deliveries",
		"mdm_package_catalogue_delivery_owners", "third_party_patcher_enrolment_title_claims"}
	hold := func(phase string) {
		t.Helper()
		before := kit.snapshot(append(work, "mdm_package_catalogue_items", "api_agent_domain_events", "api_agent_resource_effects")...)
		w := kit.bearer(kit.grant.Secret, http.MethodPost, route, reserve, "")
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"error":"delivery-route-held"`) {
			t.Fatalf("%s: patcher reservation = %d %s, want 409 delivery-route-held", phase, w.Code, w.Body)
		}
		var current string
		if err := kit.pool.QueryRow(kit.ctx, `SELECT delivery_route FROM mdm_package_catalogue_items WHERE id=$1`, side.item).Scan(&current); err != nil || current != pkgcatalogue.RouteCommand {
			t.Fatalf("%s: a refused handover changed the delivery route to %q (%v)", phase, current, err)
		}
		kit.unchanged(before)
	}
	hold("sent native install")
	e.answer(t, side.enrolment, delivery.CommandUUID, nil)
	hold("acknowledged but not verified native install")

	var verification string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT c.command_uuid FROM mdm_enterprise_application_deliveries d
 JOIN mdm_commands c ON c.id=d.verification_command_id WHERE d.id=$1`, delivery.ID).Scan(&verification); err != nil {
		t.Fatal(err)
	}
	e.answer(t, side.enrolment, verification, map[string]any{"InstalledApplicationList": []any{map[string]any{
		"Identifier": side.bundle, "ShortVersion": rev.TargetVersion, "Version": rev.TargetVersion, "Installing": false,
	}}})
	var state string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT verification_state FROM mdm_enterprise_application_deliveries WHERE id=$1`, delivery.ID).Scan(&state); err != nil || state != "installed" {
		t.Fatalf("matching inventory must verify the native delivery: state %q (%v)", state, err)
	}
	before := kit.snapshot(work...)
	released := kit.bearer(kit.grant.Secret, http.MethodPost, route, reserve, "")
	var item pkgcatalogue.Item
	if released.Code != http.StatusOK {
		t.Fatalf("after inventory verification: patcher reservation = %d %s, want 200", released.Code, released.Body)
	}
	kit.decode(released, &item)
	if item.ID != side.item || item.DeliveryRoute != pkgcatalogue.RoutePatcher {
		t.Fatalf("unexpected reservation readback: %+v", item)
	}
	kit.unchanged(before)
}
