package fleetbrewfilesuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/migrationwave"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

// offerKit is an agent kit with one approved catalogue revision and every
// route an agent credential can store a rule input or change a group through.
type offerKit struct {
	*agentKit
	e        *k1CatEnv
	metadata *devicemeta.Service
	item     uuid.UUID
	revision string
}

func newOfferKit(t *testing.T, configure ...func(*agentKit, *httpapi.RouterConfig, *deviceread.Service)) *offerKit {
	t.Helper()
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: flatpkgtest.DefaultTeam})
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var service *pkgcatalogue.Service
	var metadata *devicemeta.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.withGroups(config)
		correlation, err := deviceread.NewService(kit.pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
		must(err)
		config.MDMLayer = &httpapi.MDMLayerRoutesConfig{Sessions: kit.sessions, Authoring: layercompose.NewAuthoring(kit.pool, nil, nil), Correlation: correlation, Control: layercompose.NewControlWriter(kit.pool), ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 16, PageItems: 100}
		config.OwnerCustomAttributes = &httpapi.OwnerCustomAttributeRoutesConfig{Sessions: kit.sessions, Service: customattribute.NewService(kit.pool), ExpectedOrigin: agentKitOrigin}
		limits := devicemeta.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 16, CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 1024, DetailImportRows: 10, AttachmentBytes: 1 << 16, AttachmentsPerDevice: 10}
		metadata, err = devicemeta.NewService(kit.pool, limits)
		must(err)
		config.DeviceDetails = &httpapi.DeviceDetailsRoutesConfig{Sessions: kit.sessions, Service: metadata, ExpectedOrigin: agentKitOrigin, ResponseBytes: limits.ResponseBytes, AttachmentBytes: limits.AttachmentBytes}
		config.DeviceMetadata = &httpapi.DeviceMetadataRoutesConfig{Sessions: kit.sessions, Service: metadata, ExpectedOrigin: agentKitOrigin, Limits: limits}
		updates := update.NewService(kit.pool, audit.NewPostgresAppender(), func(endpointupdate.ManifestV1) (bool, error) { return true, nil }, func(endpointupdate.RollbackDirectiveV1) (bool, error) { return true, nil })
		config.OwnerEndpointUpdate = &httpapi.OwnerEndpointUpdateRoutesConfig{Sessions: kit.sessions, Service: updates, ExpectedOrigin: agentKitOrigin, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20}

		service, err = pkgcatalogue.NewService(kit.pool)
		must(err)
		dir := t.TempDir()
		// #nosec G302 -- a directory needs its search bit; the store refuses group or world write.
		must(os.Chmod(dir, 0o700))
		store, err := pkgcatalogue.NewStore(dir)
		must(err)
		t.Cleanup(func() { _ = store.Close() })
		must(service.EnableAdmission(store, authority.Policy(flatpkgtest.DefaultTeam)))
		deliveries, err := appinstall.NewService(kit.pool, agentKitOrigin)
		must(err)
		must(service.EnableDelivery(deliveries, "https://packages.example.test", inventory.NewService(kit.pool)))
		admission, err := quota.NewCatalogueRequestController(quota.CatalogueRequestPolicy{LocalUserMaximum: 10, LocalUserWindow: time.Hour})
		must(err)
		must(service.EnableSelfService(admission))
		config.MDMPackageCatalogue = &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
		for _, addRoutes := range configure {
			addRoutes(kit, config, correlation)
		}
	})
	e := &k1CatEnv{kit: kit, service: service, authority: authority, queue: command.NewPostgresQueue(kit.pool)}
	side := &k1CatSide{name: "Offered tool", installer: "com.example.offered.pkg", bundle: "com.example.offered"}
	item, _, err := service.CreateItem(kit.ctx, kit.owner, pkgcatalogue.ItemInput{DisplayName: side.name, InstallerIdentifier: side.installer, PublisherTeamID: flatpkgtest.DefaultTeam,
		TargetBundleIdentifier: side.bundle, TargetVersionField: "CFBundleShortVersionString"})
	must(err)
	raw := e.build(t, side, "1.2.3")
	revision, _, err := service.AdmitRevision(kit.ctx, kit.owner, uuid.MustParse(item.ID), bytes.NewReader(raw), -1, nil)
	must(err)
	_, err = service.ApproveRevision(kit.ctx, kit.owner, uuid.MustParse(item.ID), uuid.MustParse(revision.ID), sha256.Sum256(raw))
	must(err)
	return &offerKit{agentKit: kit, e: e, metadata: metadata, item: uuid.MustParse(item.ID), revision: revision.ID}
}

func (kit *offerKit) offersPath() string {
	return "/api/v1/mdm/package-catalogue/items/" + kit.item.String() + "/self-service-offers"
}

// offer makes the Owner's offer of the approved revision to a group.
func (kit *offerKit) offer(group, approval string) string {
	kit.t.Helper()
	w := kit.console("POST", kit.offersPath(), `{"groupId":"`+group+`","versionPolicy":"fixed","revisionId":"`+kit.revision+`","approval":"`+approval+`"}`, "")
	if w.Code != 201 {
		kit.t.Fatalf("offer (%s): %d %s", approval, w.Code, w.Body)
	}
	var out pkgcatalogue.Offer
	kit.decode(w, &out)
	return out.ID
}

func (kit *offerKit) withdraw(offer string) {
	kit.t.Helper()
	if w := kit.console("POST", kit.offersPath()+"/"+offer+"/withdrawal", "{}", ""); w.Code != 200 {
		kit.t.Fatalf("withdraw: %d %s", w.Code, w.Body)
	}
}

func (kit *offerKit) agent(method, path, body string) *httptest.ResponseRecorder {
	return kit.as(kit.grant.Secret, method, path, body)
}

// as sends the request with any bearer credential, and a key where the route takes one.
func (kit *offerKit) as(secret, method, path, body string) *httptest.ResponseRecorder {
	key := ""
	keyless := slices.ContainsFunc([]string{"/rule", "/evaluate", "/custom-attributes", "/device-tags"}, func(suffix string) bool { return strings.HasSuffix(path, suffix) })
	if method == "POST" && !keyless && !strings.Contains(path, "/migration-waves/") {
		key = "offer-" + uuid.NewString()
	}
	return kit.bearer(secret, method, path, body, key)
}

func (kit *offerKit) accepted(what string, w *httptest.ResponseRecorder) {
	kit.t.Helper()
	if w.Code != 200 && w.Code != 201 && w.Code != 204 {
		kit.t.Fatalf("%s: %d %s, want accepted", what, w.Code, w.Body)
	}
}

// offerMac is a Mac that can take a delivery: an enrolment, and an agent device
// with a session.
type offerMac struct {
	enrolment uuid.UUID
	channel   string
	device    string
	token     [sha256.Size]byte
}

// mac is an offerMac with the one verified correlation between the two, recorded
// with no resolution.
func (kit *offerKit) mac() offerMac {
	kit.t.Helper()
	mac := kit.unresolvedMac()
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
VALUES(gen_random_uuid(),$1,$2,'verified','verified','{}'::jsonb,$3,clock_timestamp())`, mac.channel, mac.device, mac.token[:]); err != nil {
		kit.t.Fatal(err)
	}
	return mac
}

// unresolvedMac is an offerMac with no correlation. Both sides report one serial,
// model and OS, so a resolution may bind them.
func (kit *offerKit) unresolvedMac() offerMac {
	kit.t.Helper()
	mac := offerMac{enrolment: kit.e.mac(kit.t), device: kit.device()}
	mac.token = sha256.Sum256([]byte("offer-session-" + mac.device))
	key, challenge, observation := uuid.New(), uuid.New(), uuid.New()
	if err := kit.pool.QueryRow(kit.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, mac.enrolment).Scan(&mac.channel); err != nil {
		kit.t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,'key','active',clock_timestamp())`, []any{key, mac.device}},
		{`INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
VALUES($1,$2,$3,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge, mac.device, key}},
		{`INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES(gen_random_uuid(),$1,$2,$3,$4,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{mac.device, key, challenge, mac.token[:]}},
		{`UPDATE mdm_devices SET serial_number=$2,model_identifier='MacBookPro18,1',operating_system='macOS',os_version='26.0' WHERE device_channel_id=$1`, []any{mac.channel, mac.device}},
		{`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
SELECT $1,$2::uuid,clock_timestamp(),clock_timestamp(),$3,jsonb_build_object('hardware',jsonb_build_object('serialNumber',$2::uuid::text,'modelIdentifier','MacBookPro18,1'),'operatingSystem',jsonb_build_object('name','macOS','version','26.0'))`, []any{observation, mac.device, mac.token[:]}},
		{`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp(),clock_timestamp())`, []any{mac.device, observation}},
	} {
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, statement.sql, statement.args...); err != nil {
			kit.t.Fatal(err)
		}
	}
	return mac
}

func (kit *offerKit) submit(mac offerMac, offerID string) (pkgcatalogue.SelfServiceRequest, error) {
	digest, fingerprint := sha256.Sum256([]byte(uuid.NewString())), sha256.Sum256([]byte("install"))
	request, _, err := kit.e.service.SubmitSelfServiceRequest(context.Background(), endpoint.SessionTokenDigest(mac.token[:]), pkgcatalogue.DeviceRequestInput{ItemID: kit.item,
		OfferID: uuid.MustParse(offerID), RevisionID: uuid.MustParse(kit.revision), LocalUser: pkgcatalogue.DeviceLocalUser{UID: 501, AuditSessionID: 100017}, IdempotencyDigest: digest[:], RequestFingerprint: fingerprint[:]})
	return request, err
}

// install submits until the Mac's answer lets the delivery queue.
func (kit *offerKit) install(mac offerMac, offerID string) (pkgcatalogue.SelfServiceRequest, error) {
	kit.t.Helper()
	request, err := kit.submit(mac, offerID)
	if err != nil || request.State != pkgcatalogue.RequestAwaitingInventory {
		return request, err
	}
	kit.e.answerInventory(kit.t, mac.enrolment)
	return kit.submit(mac, offerID)
}

func offerGroupPath(group, suffix string) string { return "/api/v1/device-groups/" + group + suffix }

func offerMembers(name string, devices ...string) string {
	quoted := make([]string, len(devices))
	for i, device := range devices {
		quoted[i] = `"` + device + `"`
	}
	return `{"name":"` + name + `","endpointIds":[` + strings.Join(quoted, ",") + `]}`
}

// An offer without approval queues an install on whichever Mac in its group asks
// (#1573). An agent credential has its Owner's authority over such a group: it
// changes the members, the rule and the evaluation, a member's request then
// installs, and each change names the credential's use and its Owner.
func TestAgentGrantChoosesWhoAnOfferWithoutApprovalReaches(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t)
	mac, outside, agentless, former := kit.mac(), kit.mac(), kit.mac(), kit.mac()
	static, dynamic := kit.group("Offered"), kit.group("Offered by rule")
	const revisions, rule, evaluate = "POST /api/v1/device-groups/{groupId}/revisions", "POST /api/v1/device-groups/{groupId}/rule", "POST /api/v1/device-groups/{groupId}/rule/evaluate"
	const everyMac, noMac = `{"predicate":{"fact":"platform","op":"equals","value":"macos"}}`, `{"not":{"predicate":{"fact":"platform","op":"equals","value":"macos"}}}`
	kit.accepted("seed rule", kit.console("POST", offerGroupPath(dynamic, "/rule"), noMac, ""))
	offers := []string{kit.offer(static, "not-required"), kit.offer(dynamic, "not-required")}
	if _, err := kit.submit(mac, offers[0]); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("a Mac outside every offered group: %v; want not found", err)
	}

	// The ordinary permission checks still hold these groups.
	before := kit.snapshot("device_groups", "device_group_revisions", "device_group_memberships", "device_group_rules", "device_group_rule_evaluations", "device_group_mutation_receipts", "api_agent_resource_effects", "api_agent_domain_events")
	for name, secret := range kit.unentitled() {
		kit.denied(name+" revision", kit.as(secret, "POST", offerGroupPath(static, "/revisions"), offerMembers("Offered", mac.device)))
		kit.denied(name+" rule", kit.as(secret, "POST", offerGroupPath(dynamic, "/rule"), everyMac))
		kit.denied(name+" evaluation", kit.as(secret, "POST", offerGroupPath(dynamic, "/rule/evaluate"), "{}"))
	}
	kit.unchanged(before)

	kit.accepted("agent revision", kit.agent("POST", offerGroupPath(static, "/revisions"), offerMembers("Offered", mac.device)))
	kit.attributed(revisions, static)
	kit.accepted("agent rule", kit.agent("POST", offerGroupPath(dynamic, "/rule"), everyMac))
	kit.attributed(rule, dynamic)
	kit.domainEvent(rule, "device-group.rule.changed", dynamic)
	kit.accepted("agent evaluation", kit.agent("POST", offerGroupPath(dynamic, "/rule/evaluate"), "{}"))
	kit.attributed(evaluate, dynamic)
	for group, member := range map[string]string{static: mac.device, dynamic: outside.device} {
		if !kit.member(group, member) {
			t.Fatalf("%s is not a member of %s after the agent's change", member, group)
		}
	}
	// One offer reaches the Mac below: an agent's rule also takes members out.
	kit.accepted("agent rule that matches nothing", kit.agent("POST", offerGroupPath(dynamic, "/rule"), noMac))
	kit.accepted("agent evaluation of it", kit.agent("POST", offerGroupPath(dynamic, "/rule/evaluate"), "{}"))
	if kit.member(dynamic, outside.device) {
		t.Fatal("the agent's rule left the Mac in the group")
	}

	for _, member := range []struct {
		group, revision string
		enrolment       uuid.UUID
	}{{dynamic, "current_revision,9223372036854775807", agentless.enrolment}, {static, "current_revision-1,current_revision", former.enrolment}} {
		// #nosec G202 -- the revision expressions are the two constants above.
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,removed_revision,enrolment_id) SELECT id,`+member.revision+`,$2 FROM device_groups WHERE id=$1`, member.group, member.enrolment); err != nil {
			t.Fatal(err)
		}
	}

	// The member's correlation decides which enrolment its request installs on.
	path, body := resolutionCall(outside, mac.device)
	correlations := kit.snapshot("mdm_agent_device_correlations", "mdm_correlation_resolutions", "api_agent_resource_effects")
	if w := kit.agent("POST", path, body); w.Code != 409 {
		t.Fatalf("duplicate binding: %d %s, want 409", w.Code, w.Body)
	}
	kit.unchanged(correlations)
	kit.accepted("agent unbinds a member", kit.agentResolves(mac, "null"))
	kit.unresolved("unbound member", mac, offers[0])
	kit.accepted("agent restores the member's verified binding", kit.agentResolves(mac, mac.device))
	for what, other := range map[string]offerMac{"an agentless member": agentless, "a Mac no offer reaches": outside, "a Mac whose enrolment was a member of an earlier revision": former} {
		kit.accepted("agent unbinds "+what, kit.agentResolves(other, "null"))
	}

	request, err := kit.install(mac, offers[0])
	if err != nil || request.State != pkgcatalogue.RequestQueued || request.EnrolmentID != mac.enrolment.String() {
		t.Fatalf("the agent's member asked: %+v (%v), want queued", request, err)
	}

	// The agent can take the Mac out again, and a withdrawn offer reaches nobody.
	kit.accepted("agent removes the member", kit.agent("POST", offerGroupPath(static, "/revisions"), offerMembers("Offered")))
	if _, err := kit.submit(mac, offers[0]); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("a request after the agent removed the Mac: %v; want not found", err)
	}
	for _, offer := range offers {
		kit.withdraw(offer)
	}
	kit.accepted("agent revision after the withdrawal", kit.agent("POST", offerGroupPath(static, "/revisions"), offerMembers("Offered", outside.device)))
	if _, err := kit.submit(outside, offers[0]); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("a request under a withdrawn offer: %v; want not found", err)
	}
}

// member reports whether the device is in the group's current revision.
func (kit *offerKit) member(group, device string) bool {
	kit.t.Helper()
	var found bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT EXISTS(SELECT 1 FROM device_groups g JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision WHERE g.id=$1 AND m.endpoint_id=$2)`, group, device).Scan(&found); err != nil {
		kit.t.Fatal(err)
	}
	return found
}

// unentitled are credentials without the authority these writes need: a token
// that only plans fleet configuration, and grants whose issuer is disabled or is no longer
// an Owner.
func (kit *offerKit) unentitled() map[string]string {
	kit.t.Helper()
	planner, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "Planner", Scopes: []apitoken.Scope{apitoken.FleetConfigPlan}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		kit.t.Fatal(err)
	}
	lost := kit.lostOwnerGrants()
	return map[string]string{"fleet configuration plan token": planner.Secret, "disabled issuer": lost[0].Secret, "demoted issuer": lost[1].Secret}
}

func (kit *offerKit) denied(what string, w *httptest.ResponseRecorder) {
	kit.t.Helper()
	if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		kit.t.Fatalf("%s: %d %s, want 403 or 401", what, w.Code, w.Body)
	}
}

// factWrite is one write that decides a rule fact.
type factWrite struct {
	name string
	// prepare is the Owner's set-up of one write.
	prepare func()
	send    func(secret string) *httptest.ResponseRecorder
	// operation is the route's admitted operation. event is the audit event the
	// write appends, and "" for a write whose receipt is its record.
	operation, event string
}

// detailWrites are writes of the device's operator details, by the rule fact each
// decides: a CSV import, single-device edits, tags and note changes.
func (kit *offerKit) detailWrites(device string) map[string][]factWrite {
	kit.t.Helper()
	const changed = "device.details.changed"
	count := 0
	value := func() string {
		count++
		return "value " + strconv.Itoa(count)
	}
	date := func() string {
		count++
		return time.Date(2028, 1, count, 0, 0, 0, 0, time.UTC).Format(time.DateOnly)
	}
	price := func() string {
		count++
		return strconv.Itoa(count) + ".25"
	}
	encode := func(value any) string {
		kit.t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			kit.t.Fatal(err)
		}
		return string(raw)
	}
	notes := "/api/v1/devices/" + device + "/notes"
	const noteRoute = "POST /api/v1/devices/{deviceId}/notes"
	var note string
	seedNote := func() {
		kit.t.Helper()
		w := kit.console("POST", notes, `{"body":"`+value()+`"}`, "offer-note-"+uuid.NewString())
		kit.accepted("Owner note", w)
		var receipt devicemeta.MutationReceipt
		kit.decode(w, &receipt)
		note = receipt.SubjectID
	}
	imported := func(field string, next func() string) factWrite {
		var input devicemeta.ImportInput
		return factWrite{name: "import of " + field, operation: "POST /api/v1/device-details/import", event: changed, prepare: func() {
			kit.t.Helper()
			document := "serialNumber," + field + "\n" + device + "," + next() + "\n"
			preview, err := kit.metadata.PreviewImport(kit.ctx, kit.owner, document)
			if err != nil || preview.Problem != nil || preview.Counts != (devicemeta.ImportCounts{Changed: 1}) {
				kit.t.Fatalf("preview of %q = %+v, %v", document, preview, err)
			}
			input = devicemeta.ImportInput{CSV: document, PlanDigest: preview.PlanDigest}
		}, send: func(secret string) *httptest.ResponseRecorder {
			return kit.as(secret, "POST", "/api/v1/device-details/import", encode(input))
		}}
	}
	set := func(field string, change func(*devicemeta.DetailsInput, *string)) factWrite {
		return factWrite{name: "edit of " + field, operation: "POST /api/v1/devices/{deviceId}/details", event: changed, send: func(secret string) *httptest.ResponseRecorder {
			held, err := kit.metadata.ReadDetails(kit.ctx, kit.owner, device)
			if err != nil {
				kit.t.Fatal(err)
			}
			input, next := held.Details.DetailsInput, value()
			change(&input, &next)
			return kit.as(secret, "POST", "/api/v1/devices/"+device+"/details", encode(input))
		}}
	}
	return map[string][]factWrite{
		"custodian": {
			imported(devicemeta.FieldCustodian, value),
			{name: "custodian", operation: "POST /api/v1/devices/{deviceId}/custodians", send: func(secret string) *httptest.ResponseRecorder {
				return kit.as(secret, "POST", "/api/v1/devices/"+device+"/custodians", `{"label":"pool-a"}`)
			}},
		},
		"asset_tag":              {imported(devicemeta.FieldAssetTag, value), set(devicemeta.FieldAssetTag, func(input *devicemeta.DetailsInput, next *string) { input.AssetTag = next })},
		"department":             {imported(devicemeta.FieldDepartment, value), set(devicemeta.FieldDepartment, func(input *devicemeta.DetailsInput, next *string) { input.Department = next })},
		"location":               {imported(devicemeta.FieldLocation, value), set(devicemeta.FieldLocation, func(input *devicemeta.DetailsInput, next *string) { input.Location = next })},
		"operator.purchase_date": {imported(devicemeta.FieldPurchaseDate, date)},
		"operator.supplier":      {imported(devicemeta.FieldSupplier, value)},
		"operator.order_number":  {imported(devicemeta.FieldOrderNumber, value)},
		"operator.warranty_end":  {imported(devicemeta.FieldWarrantyEnd, date)},
		"operator.lease_end":     {imported(devicemeta.FieldLeaseEnd, date)},
		"operator.price":         {imported(devicemeta.FieldPrice, price)},
		"operator.tags": {{name: "tag add", operation: "POST /api/v1/device-tags", event: changed, send: func(secret string) *httptest.ResponseRecorder {
			return kit.as(secret, "POST", "/api/v1/device-tags", encode(devicemeta.TagsInput{DeviceIDs: []string{device}, Add: []string{value()}, Remove: []string{}}))
		}}},
		"notes": {
			imported(devicemeta.FieldNotes, value),
			{name: "note create", operation: noteRoute, send: func(secret string) *httptest.ResponseRecorder {
				return kit.as(secret, "POST", notes, `{"body":"`+value()+`"}`)
			}},
			{name: "note supersede", operation: noteRoute + "/{noteId}/supersede", prepare: seedNote, send: func(secret string) *httptest.ResponseRecorder {
				return kit.as(secret, "POST", notes+"/"+note+"/supersede", `{"body":"`+value()+`"}`)
			}},
			{name: "note redact", operation: noteRoute + "/{noteId}/redact", prepare: seedNote, send: func(secret string) *httptest.ResponseRecorder {
				return kit.as(secret, "POST", notes+"/"+note+"/redact", "")
			}},
		},
	}
}

// offerInputTables hold what the writes of these tests store.
var offerInputTables = []string{"device_custodian_assignments", "device_details", "device_detail_imports", "device_operator_note_entries", "device_operator_note_revisions", "device_metadata_mutation_receipts",
	"managed_endpoints", "mdm_agent_device_correlations", "mdm_correlation_resolutions", "device_groups", "device_group_revisions", "device_group_memberships", "device_group_mutation_receipts",
	"posture_cohort_exceptions", "mdm_migration_waves", "mdm_migration_wave_devices", "custom_attribute_state", "custom_attribute_definition_sets", "audit_events", "api_agent_resource_effects", "api_agent_domain_events"}

// An endpoint secret and an offer without approval target one group. An agent
// credential stores every input its rule can read, as its Owner may, and each
// write names the credential's use and its Owner. A credential without the
// permission stores nothing.
func TestAgentGrantStoresEveryFactAProtectedRuleReads(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t, func(kit *agentKit, config *httpapi.RouterConfig, _ *deviceread.Service) {
		waves, err := migrationwave.NewService(kit.pool, audit.NewPostgresAppender(), migrationwave.AppleBusiness{})
		if err != nil {
			t.Fatal(err)
		}
		config.MigrationWaves = &httpapi.MigrationWaveRoutesConfig{Sessions: kit.sessions, Service: waves, ExpectedOrigin: agentKitOrigin}
	})
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	device, channel := kit.mac().device, k1LayerChannel(kit.agentKit)
	protected, excepted, source := kit.group("Protected"), kit.group("Excepted"), kit.group("Reference source")
	exec(`INSERT INTO posture_cohort_exceptions(id,group_id,group_revision,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,1,'macos','firewall',$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, uuid.New(), excepted, kit.owner.UserID)
	// A rule is saved only if the wave it names exists: vocabularyRule's sample id.
	const sample = "0b7c1e2a-3d4f-4a5b-8c6d-7e8f9a0b1c2d"
	exec(`INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at) VALUES($1,'Protected',$2,clock_timestamp(),clock_timestamp())`, sample, kit.owner.UserID)
	setRule := func(rule string) {
		t.Helper()
		kit.accepted("rule "+rule, kit.console("POST", offerGroupPath(protected, "/rule"), rule, ""))
	}
	setRule(`{"predicate":{"fact":"liveness","op":"equals","value":"stale"}}`)
	kit.offer(protected, "not-required")
	secret := uuid.New()
	exec(`INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,'Protected','PROTECTED_SECRET',$2,clock_timestamp())`, secret, kit.owner.UserID)
	exec(`INSERT INTO endpoint_secret_group_targets(secret_id,group_id) VALUES($1,$2)`, secret, protected)

	serials := 0
	correlate := factWrite{name: "correlation", operation: k1LayerResolutionRoute, event: "mdm.correlation.resolved", send: func(secret string) *httptest.ResponseRecorder {
		return kit.as(secret, "POST", "/api/v1/mdm/device-correlations/"+channel+"/resolutions", `{"agentDeviceId":null}`)
	}}
	writes := kit.detailWrites(device)
	writes["ring"] = []factWrite{{name: "ring", operation: "PUT /api/v1/devices/{deviceId}/update-ring", event: string(audit.DeviceUpdateRingAssigned), send: func(secret string) *httptest.ResponseRecorder {
		return kit.as(secret, "PUT", "/api/v1/devices/"+device+"/update-ring", `{"ring":"early"}`)
	}}}
	writes["migration_wave"] = []factWrite{{name: "migration wave devices", operation: "POST /api/v1/mdm/migration-waves/{waveId}/devices", event: string(audit.MDMMigrationWaveDevicesAdded), send: func(secret string) *httptest.ResponseRecorder {
		serials++
		return kit.as(secret, "POST", "/api/v1/mdm/migration-waves/"+sample+"/devices", `{"devices":[{"serialNumber":"SYN-OFFER-`+strconv.Itoa(serials)+`"}]}`)
	}}}
	writes["agent_present"] = []factWrite{correlate}
	writes["posture_rule"] = []factWrite{correlate}
	unentitled := kit.unentitled()
	store := func(fact string, write factWrite) {
		t.Helper()
		what := write.name + " while a protected rule reads " + fact
		if write.prepare != nil {
			write.prepare()
		}
		before := kit.snapshot(offerInputTables...)
		for name, secret := range unentitled {
			kit.denied(what+" by a "+name, write.send(secret))
		}
		kit.unchanged(before)
		kit.accepted(what, write.send(kit.grant.Secret))
		if write.event != "" {
			kit.domainEvent(write.operation, write.event, "")
			return
		}
		var recorded int
		if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FROM device_metadata_mutation_receipts WHERE agent_use_id=$1 AND actor_user_id=$2 AND device_id=$3`, kit.lastUse(write.operation), kit.owner.UserID, device).Scan(&recorded); err != nil || recorded != 1 {
			t.Fatalf("%s: %d receipts name the credential's use and its Owner (%v), want 1", what, recorded, err)
		}
	}
	options := map[string]groups.PredicateOption{}
	for _, option := range groups.PredicateOptions() {
		options[option.Fact] = option
		if strings.HasPrefix(option.Fact, "ddm.") && writes["ddm"] == nil {
			writes["ddm"], options["ddm"] = []factWrite{correlate}, option
		}
	}
	for fact, all := range writes {
		option, known := options[fact]
		if !known {
			t.Fatalf("%s is in no vocabulary", fact)
		}
		// Nested, so the fact is anywhere in the rule tree.
		setRule(`{"any":[{"predicate":{"fact":"liveness","op":"equals","value":"stale"}},{"not":` + vocabularyRule(t, option, source) + `}]}`)
		for _, write := range all {
			store(fact, write)
		}
	}

	// A custom attribute's fact is decided by its published definition.
	const attributes = "/api/v1/custom-attributes"
	publish := func(definitions string) string {
		t.Helper()
		var revision string
		if err := kit.h.MigrationPool().QueryRow(kit.ctx, `SELECT current_revision::text FROM custom_attribute_state`).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		return `{"expectedRevision":` + revision + `,"definitions":[` + definitions + `]}`
	}
	definition := func(name, valueType string) string {
		return `{"definitionId":"` + sample + `","name":"` + name + `","valueType":"` + valueType + `"}`
	}
	kit.accepted("Owner publishes", kit.console("POST", attributes, publish(definition("Department", "string")), ""))
	setRule(`{"not":{"predicate":{"fact":"custom_attribute.` + sample + `","op":"present","value":""}}}`)
	for what, definitions := range map[string]string{"renaming": definition("Team", "string"), "retyping": definition("Department", "integer"), "removing": ""} {
		store("a custom attribute", factWrite{name: what + " its definition", operation: "POST " + attributes, event: string(audit.CustomAttributeDefinitionsPublished), send: func(secret string) *httptest.ResponseRecorder {
			return kit.as(secret, "POST", attributes, publish(definitions))
		}})
	}

	// Changing a static group ends its compliance exception and so moves posture.
	setRule(`{"predicate":{"fact":"posture_verdict","op":"equals","value":"compliant"}}`)
	kit.accepted("revising an excepted group while a protected rule reads posture", kit.agent("POST", offerGroupPath(excepted, "/revisions"), offerMembers("Excepted")))
	kit.attributed("POST /api/v1/device-groups/{groupId}/revisions", excepted)

	// The stored fact and an evaluation, both the agent's, add the device.
	setRule(`{"predicate":{"fact":"custodian","op":"equals","value":"pool-a"}}`)
	kit.accepted("agent evaluation", kit.agent("POST", offerGroupPath(protected, "/rule/evaluate"), "{}"))
	if !kit.member(protected, device) {
		t.Fatal("the device whose custodian the agent set did not join the protected group")
	}
}

// vocabularyRule is a valid predicate for any fact of the vocabulary.
func vocabularyRule(t *testing.T, option groups.PredicateOption, groupID string) string {
	t.Helper()
	if option.Fact == secrettarget.DeviceGroupFact {
		if groupID == "" {
			t.Fatal("a membership predicate needs a saved source group")
		}
		return `{"predicate":{"fact":"device_group","op":"present","value":"` + groupID + `"}}`
	}
	values := []string{}
	for _, choice := range option.Choices {
		values = append(values, choice.Value)
	}
	for _, operator := range option.Operators {
		for _, value := range append(values, "1", "0b7c1e2a-3d4f-4a5b-8c6d-7e8f9a0b1c2d", "2026-01-01") {
			for _, parameter := range []string{"", "firewall"} {
				if _, err := groups.CanonicalizeRule(groups.Rule{Predicate: &groups.Predicate{Fact: option.Fact, Op: operator, Value: value, Package: parameter}}); err == nil {
					body := `{"predicate":{"fact":"` + option.Fact + `","op":"` + operator + `","value":"` + value + `"`
					if parameter != "" {
						body += `,"package":"` + parameter + `"`
					}
					return body + `}}`
				}
			}
		}
	}
	t.Fatalf("no valid sample predicate for %q", option.Fact)
	return ""
}

// A full-access credential can plan and write details without a session, those
// that determine access to an unreviewed offer included.
func TestAgentGrantDetailsAttribution(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t)
	mac := kit.mac()
	group := kit.group("Offered")
	kit.accepted("Owner rule", kit.console("POST", offerGroupPath(group, "/rule"), `{"predicate":{"fact":"asset_tag","op":"equals","value":"pool"}}`, ""))
	kit.offer(group, "not-required")
	const previewPath = "/api/v1/device-details/import/preview"
	const applyPath = "/api/v1/device-details/import"
	const setRoute = "POST /api/v1/devices/{deviceId}/details"
	const changedEvent = "device.details.changed"
	const setKey, importKey = "fixture-set-key", "fixture-import-key"
	setPath := "/api/v1/devices/" + mac.device + "/details"
	encode := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	agent := func(path, body, key string) *httptest.ResponseRecorder {
		return kit.bearer(kit.grant.Secret, http.MethodPost, path, body, key)
	}
	preview := func(document string) string {
		t.Helper()
		before := kit.snapshot(offerInputTables...)
		body := encode(map[string]string{"csv": document})
		human := kit.console(http.MethodPost, previewPath, body, "")
		got := agent(previewPath, body, "")
		if human.Code != http.StatusOK || got.Code != http.StatusOK || !bytes.Equal(human.Body.Bytes(), got.Body.Bytes()) {
			t.Fatalf("preview browser=%d bearer=%d; want matching successful plans", human.Code, got.Code)
		}
		var result devicemeta.ImportPreview
		kit.decode(got, &result)
		if result.Problem != nil || result.Counts.Changed != 1 || len(result.Rows) != 1 || result.Rows[0].DeviceID == nil || *result.Rows[0].DeviceID != mac.device || result.PlanDigest == "" {
			t.Fatal("preview did not resolve the exact fixture device")
		}
		kit.lastUse("POST " + previewPath)
		if w := agent(previewPath, body, "unexpected-preview-key"); w.Code != http.StatusBadRequest {
			t.Errorf("preview with a key = %d, want 400", w.Code)
		}
		kit.unchanged(before)
		return encode(devicemeta.ImportInput{CSV: document, PlanDigest: result.PlanDigest})
	}

	protected := preview("serialNumber,assetTag,notes\n" + mac.device + ",pool,fixture-note\n")
	protectedSet := `{"assetTag":"pool","department":null,"location":null}`
	before := kit.snapshot(offerInputTables...)
	badCSV := encode(map[string]string{"csv": "serialNumber,notAField\n" + mac.device + ",fixture\n"})
	w := agent(previewPath, badCSV, "")
	kit.accepted("preview reports a closed-column problem", w)
	var invalidPreview devicemeta.ImportPreview
	kit.decode(w, &invalidPreview)
	if invalidPreview.Problem == nil || invalidPreview.Problem.Code != "unknown_column" || invalidPreview.Counts.Changed != 0 {
		t.Fatal("preview admitted an unsupported CSV field")
	}
	if w := kit.bearer(uuid.NewString(), http.MethodPost, previewPath, badCSV, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("preview with an invalid bearer = %d, want 401", w.Code)
	}
	for _, request := range []struct{ path, body, key string }{
		{setPath, protectedSet, setKey},
		{applyPath, protected, importKey},
	} {
		mixed := kit.request(http.MethodPost, request.path, request.body, request.key)
		mixed.Header.Set("Authorization", "Bearer "+kit.grant.Secret)
		mixed.Header.Set("Origin", agentKitOrigin)
		if w := kit.serve(mixed); w.Code != http.StatusBadRequest {
			t.Errorf("mixed browser and bearer request = %d, want 400", w.Code)
		}
	}
	if w := agent(setPath, `{"custodian":"not-a-set-field"}`, "invalid-field-key"); w.Code != http.StatusBadRequest {
		t.Errorf("unsupported set field = %d, want 400", w.Code)
	}
	if w := agent("/api/v1/devices/"+uuid.NewString()+"/details", protectedSet, "unknown-device-key"); w.Code != http.StatusNotFound {
		t.Errorf("unknown device = %d, want 404", w.Code)
	}
	kit.unchanged(before)

	kit.accepted("Owner import", kit.console(http.MethodPost, applyPath, protected, importKey))
	kit.accepted("Owner edit", kit.console(http.MethodPost, setPath, `{"assetTag":"fixture-owner-tag","department":null,"location":null}`, setKey))

	// The same raw keys under a grant do not replay the browser's receipts.
	const agentSet = `{"assetTag":"fixture-agent-tag","department":"fixture-department","location":null}`
	w = agent(setPath, agentSet, setKey)
	kit.accepted("agent detail edit", w)
	var edit devicemeta.MutationReceipt
	kit.decode(w, &edit)
	kit.domainEvent(setRoute, changedEvent, mac.device)
	kit.assertValueFreeDetailsEvent(setRoute, `{"schemaVersion":1,"source":"console","fields":["assetTag","department"]}`)
	var receiptLinked bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT EXISTS(SELECT 1 FROM device_metadata_mutation_receipts WHERE agent_use_id=$1 AND actor_user_id=$2 AND device_id=$3 AND action='details.set')`, kit.lastUse(setRoute), kit.owner.UserID, mac.device).Scan(&receiptLinked); err != nil || !receiptLinked {
		t.Fatal("set receipt did not identify the issuing Owner and credential use")
	}

	imported := preview("serialNumber,location\n" + mac.device + ",fixture-location\n")
	if w := agent(applyPath, imported, ""); w.Code != http.StatusBadRequest {
		t.Errorf("apply without a key = %d, want 400", w.Code)
	}
	w = agent(applyPath, imported, importKey)
	kit.accepted("agent import", w)
	var applied devicemeta.ImportReceipt
	kit.decode(w, &applied)
	kit.domainEvent("POST "+applyPath, changedEvent, mac.device)
	kit.assertValueFreeDetailsEvent("POST "+applyPath, `{"schemaVersion":1,"source":"import","fields":["location"],"importId":"`+applied.ImportID+`"}`)

	before = kit.snapshot(offerInputTables...)
	w = agent(setPath, agentSet, setKey)
	kit.accepted("agent detail replay", w)
	var editReplay devicemeta.MutationReceipt
	kit.decode(w, &editReplay)
	w = agent(applyPath, imported, importKey)
	kit.accepted("agent import replay", w)
	var importReplay devicemeta.ImportReceipt
	kit.decode(w, &importReplay)
	if !editReplay.Replayed || editReplay.SubjectID != edit.SubjectID || !editReplay.RecordedAt.Equal(edit.RecordedAt) ||
		!importReplay.Replayed || importReplay.ImportID != applied.ImportID || !importReplay.AppliedAt.Equal(applied.AppliedAt) {
		t.Fatal("replay did not return the original receipts")
	}
	if w := agent(applyPath, imported, "stale-preview-another-key"); w.Code != http.StatusConflict {
		t.Errorf("apply a stale plan under a new key = %d, want 409", w.Code)
	}
	kit.unchanged(before)
	var details devicemeta.DeviceDetails
	w = kit.console(http.MethodGet, setPath, "", "")
	kit.accepted("Owner sees stored details", w)
	kit.decode(w, &details)
	if details.Details.AssetTag == nil || *details.Details.AssetTag != "fixture-agent-tag" ||
		details.Details.Department == nil || *details.Details.Department != "fixture-department" ||
		details.Details.Location == nil || *details.Details.Location != "fixture-location" ||
		details.UpdatedBy == nil || *details.UpdatedBy != kit.owner.UserID {
		t.Fatal("stored details did not match the admitted writes and actor")
	}
	var doc struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
	}
	w = kit.console(http.MethodGet, "/api/v1/openapi.json", "", "")
	kit.accepted("mounted OpenAPI", w)
	kit.decode(w, &doc)
	for _, operation := range []string{setRoute, "POST " + applyPath, "POST " + previewPath} {
		if doc.Operations[operation] != string(authz.FleetMetadataManage) {
			t.Errorf("live OpenAPI does not advertise full-access credential admission for %s", operation)
		}
	}
}

func (kit *offerKit) assertValueFreeDetailsEvent(route, expected string) {
	kit.t.Helper()
	var exact bool
	err := kit.pool.QueryRow(kit.ctx, `SELECT a.data=$2::jsonb FROM audit_events a JOIN api_agent_domain_events d ON d.event_id=a.id
WHERE d.use_event_id=$1 AND a.event_type='device.details.changed'`, kit.lastUse(route), expected).Scan(&exact)
	if err != nil || !exact {
		kit.t.Fatal("details audit did not contain exactly the expected value-free facts")
	}
}

func TestAccessGroupCredentialUsesCurrentIssuer(t *testing.T) {
	t.Parallel()
	kit := newOfferKit(t)
	device := kit.mac().device
	issuer := seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Owner)
	grant := kit.mint(issuer)
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, issuer.UserID); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/devices/" + device + "/details"
	kit.accepted("fleet-wide Admin issuer", kit.as(grant.Secret, "POST", path, `{"assetTag":null,"department":"Lab","location":null}`))
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, issuer.UserID); err != nil {
		t.Fatal(err)
	}
	group := testdb.DeviceAccessGroup(t, kit.h, kit.owner.UserID, issuer.UserID, device)
	testdb.SetAccessRule(t, kit.h, kit.owner.UserID, group, `{"predicate":{"fact":"department","op":"equals","value":"Office"}}`)
	const body = `{"assetTag":null,"department":"Office","location":null}`
	kit.denied("group-limited issuer", kit.as(grant.Secret, "POST", path, body))
	kit.accepted("fleet-wide issuer", kit.agent("POST", path, body))
}
