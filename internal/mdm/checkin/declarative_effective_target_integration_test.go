package checkin

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/test/protocol"
)

// One group holds a device on a seed and one on a release. Both advertise the
// same declaration type; InstallBehavior.Version of that type starts at iOS
// 26.0. Every read is a signed check-in, so the tokens, the items, the
// per-declaration reply and Apple's absence response (404) are what a device
// would see.
func TestSignedDeclarationReadsFollowTheEffectiveTarget(t *testing.T) {
	t.Parallel()
	const (
		ordinary, beta = "com.example.app", "com.example.app.beta"
		// Both Store declarations carry the licence type Apple requires. Version
		// is the only difference in the initial payloads under comparison.
		storeInstall    = `{"BundleID":"com.example.app","InstallBehavior":{"Install":"Optional","License":{"Assignment":"Device"}`
		ordinaryPayload = storeInstall + `}}`
		betaPayload     = storeInstall + `,"Version":2}}`
		managedApp      = "com.apple.configuration.app.managed"
		advertised      = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed"]}}}},"Errors":[]}`
		unadvertised    = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}},"Errors":[]}`
	)
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	engine := declarative.NewPostgresEngine(f.pool, false)
	graph.service.WithDeclarativeEngine(engine)

	type device struct {
		transport *protocol.Transport
		channel   string
		enrolment uuid.UUID
	}
	enrol := func(transport *protocol.Transport, channel, version string) device {
		t.Helper()
		requireSignedStatus(f.ctx, t, transport, map[string]any{"MessageType": "Authenticate", "UDID": channel, "ProductName": "iPhone16,2", "OSVersion": version}, 200)
		requireSignedStatus(f.ctx, t, transport, raceToken(t, channel, "effective-target"), 200)
		d := device{transport: transport, channel: channel}
		if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&d.enrolment); err != nil {
			t.Fatal(err)
		}
		// Authenticate and TokenUpdate do not establish supervision.
		if err := mdmdb.New(f.pool).RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: channel, Supervised: pgtype.Bool{Valid: true}}); err != nil {
			t.Fatal(err)
		}
		if err := engine.Enable(f.ctx, d.enrolment, "effective target proof"); err != nil {
			t.Fatal(err)
		}
		return d
	}
	request := func(d device, endpoint, data string) signedReply {
		t.Helper()
		message := map[string]any{"MessageType": "DeclarativeManagement", "UDID": d.channel, "Endpoint": endpoint}
		if data != "" {
			message["Data"] = []byte(data)
		}
		reply := runSignedCheckin(f.ctx, d.transport, message)
		if reply.err != nil {
			t.Fatal(reply.err)
		}
		return reply
	}
	report := func(d device, body string) {
		t.Helper()
		if reply := request(d, "status", body); reply.status != 200 {
			t.Fatalf("status report = %d", reply.status)
		}
	}
	reportOS := func(d device, version, build string) {
		t.Helper()
		// The build marker makes each report new content, never a replay.
		report(d, `{"StatusItems":{"device.operating-system.version":"`+version+`","device.operating-system.build-version":"`+build+`"},"Errors":[]}`)
	}
	token := func(d device) string {
		t.Helper()
		reply := request(d, "tokens", "")
		var body struct {
			SyncTokens struct{ DeclarationsToken string }
		}
		if err := json.Unmarshal(reply.body, &body); err != nil || reply.status != 200 || body.SyncTokens.DeclarationsToken == "" {
			t.Fatalf("tokens = %d %s: %v", reply.status, reply.body, err)
		}
		return body.SyncTokens.DeclarationsToken
	}
	// items returns the server token of every listed configuration, having
	// checked that the two manifest reads agree on the declarations token.
	items := func(d device) map[string]string {
		t.Helper()
		reply := request(d, "declaration-items", "")
		var manifest declarative.Manifest
		if err := json.Unmarshal(reply.body, &manifest); err != nil || reply.status != 200 {
			t.Fatalf("declaration-items = %d %s: %v", reply.status, reply.body, err)
		}
		if got := token(d); got != manifest.DeclarationsToken {
			t.Fatalf("tokens reply %s and declaration-items %s disagree", got, manifest.DeclarationsToken)
		}
		listed := map[string]string{}
		for _, item := range manifest.Declarations.Configurations {
			listed[item.Identifier] = item.ServerToken
		}
		return listed
	}
	requireListed := func(d device, want ...string) map[string]string {
		t.Helper()
		listed := items(d)
		got := make([]string, 0, len(listed))
		for identifier := range listed {
			got = append(got, identifier)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s lists %v, want %v", d.channel, got, want)
		}
		return listed
	}
	requireServed := func(d device, identifier, serverToken string) {
		t.Helper()
		reply := request(d, "declaration/configuration/"+identifier, "")
		var body struct {
			Identifier, ServerToken string
			Payload                 struct {
				InstallBehavior struct{ Version json.RawMessage }
			}
		}
		if err := json.Unmarshal(reply.body, &body); err != nil || reply.status != 200 || body.Identifier != identifier || body.ServerToken != serverToken {
			t.Fatalf("%s = %d %s, want server token %s: %v", identifier, reply.status, reply.body, serverToken, err)
		}
		wantVersion := ""
		if identifier == beta {
			wantVersion = "2"
		}
		if got := string(body.Payload.InstallBehavior.Version); got != wantVersion {
			t.Fatalf("%s served Version = %q, want %q (empty means omitted)", identifier, got, wantVersion)
		}
	}
	requireAbsent := func(d device, identifier string) {
		t.Helper()
		if reply := request(d, "declaration/configuration/"+identifier, ""); reply.status != 404 || len(reply.body) != 0 {
			t.Fatalf("%s = %d %s, want an empty 404", identifier, reply.status, reply.body)
		}
	}
	generation := func(d device) int64 {
		t.Helper()
		var value int64
		if err := f.pool.QueryRow(f.ctx, `SELECT manifest_generation FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, d.enrolment).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}

	seed := enrol(graph.transport, f.channel, "26.0")
	releaseTransport, _ := issuedSignerTransport(t, f.h, graph.server)
	release := enrol(releaseTransport, "release-"+uuid.NewString(), "18.0")
	report(seed, advertised)
	report(release, advertised)

	save := func(identifier string, id uuid.UUID, payload string, enrolments ...uuid.UUID) (uuid.UUID, error) {
		return engine.Save(f.ctx, declarative.SaveRequest{DeclarationID: id, DeclarationClass: "configuration", DeclarationType: managedApp, Identifier: identifier, Payload: []byte(payload), EnrolmentIDs: enrolments})
	}
	refused := func(operation string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "InstallBehavior.Version") {
			t.Fatalf("%s error = %v, want a refusal naming InstallBehavior.Version", operation, err)
		}
	}
	ordinaryID, err := save(ordinary, uuid.Nil, ordinaryPayload, seed.enrolment, release.enrolment)
	if err != nil {
		t.Fatal(err)
	}
	_, err = save(beta, uuid.Nil, betaPayload, seed.enrolment, release.enrolment)
	refused("save for the mixed group", err)
	betaID, err := save(beta, uuid.Nil, betaPayload, seed.enrolment)
	if err != nil {
		t.Fatalf("save for the seed device: %v", err)
	}
	_, err = save(ordinary, ordinaryID, betaPayload)
	refused("revision assigned to the release device", err)
	refused("assignment to the release device", engine.Assign(f.ctx, betaID, release.enrolment))
	// An assignment stored before the rule: the release device is in the group.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), betaID, release.enrolment); err != nil {
		t.Fatal(err)
	}

	seedItems := requireListed(seed, ordinary, beta)
	releaseItems := requireListed(release, ordinary)
	dispatches := func(d device, identifier, token string, want int) {
		t.Helper()
		var got int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_declaration_dispatches sent
JOIN mdm_declaration_assignments assignment ON assignment.id=sent.assignment_id
JOIN mdm_declarations declaration ON declaration.id=assignment.declaration_id
JOIN mdm_declaration_revisions revision ON revision.id=sent.revision_id AND revision.declaration_id=declaration.id
JOIN mdm_devices device ON device.device_channel_id=$1 AND device.authentication_generation=sent.authentication_generation
WHERE assignment.enrolment_id=$2 AND declaration.identifier=$3 AND revision.server_token=$4 AND sent.sent_at IS NOT NULL`, d.channel, d.enrolment, identifier, token).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("signed declaration fetch dispatch count = %d, want %d", got, want)
		}
	}
	dispatches(seed, beta, seedItems[beta], 0) // A manifest listing is not a payload dispatch.
	requireServed(seed, beta, seedItems[beta])
	requireServed(seed, beta, seedItems[beta]) // An identical fetch updates the same evidence row.
	dispatches(seed, beta, seedItems[beta], 1)
	requireServed(release, ordinary, releaseItems[ordinary])
	requireAbsent(release, beta)
	dispatches(release, beta, seedItems[beta], 0)
	seedToken, seedGeneration, releaseToken := token(seed), generation(seed), token(release)
	seedUnaffected := func(step string) {
		t.Helper()
		if token(seed) != seedToken || generation(seed) != seedGeneration {
			t.Fatalf("%s changed the seed device's manifest", step)
		}
		requireServed(seed, beta, seedItems[beta])
	}

	// The release device upgrades and says so: the assignment it already had is
	// re-evaluated, with no write to the declaration.
	reportOS(release, "26.0", "upgrade")
	upgraded := token(release)
	if upgraded == releaseToken {
		t.Fatal("an OS re-observation changed the effective contents but not the token")
	}
	upgradedItems := requireListed(release, ordinary, beta)
	if upgradedItems[beta] != seedItems[beta] || upgradedItems[ordinary] != releaseItems[ordinary] {
		t.Fatalf("server tokens changed without a revision: %v", upgradedItems)
	}
	requireServed(release, beta, upgradedItems[beta])
	seedUnaffected("another device's upgrade")

	// A report that changes nothing effective leaves the contents stable.
	before := generation(release)
	reportOS(release, "26.1", "point-release")
	if token(release) != upgraded || generation(release) != before {
		t.Fatal("an OS re-observation that changed nothing effective changed the manifest")
	}

	// A stale fetch: the device still holds the list that names beta.
	reportOS(release, "18.0", "restore")
	requireAbsent(release, beta)
	if token(release) != releaseToken {
		t.Fatal("the same effective contents produced another token")
	}
	requireListed(release, ordinary)

	// A capability change withdraws the type; the stale list still names it.
	report(release, unadvertised)
	requireAbsent(release, ordinary)
	if token(release) == releaseToken {
		t.Fatal("a capability change withdrew a declaration but kept the token")
	}
	requireListed(release)
	report(release, advertised)
	requireServed(release, ordinary, releaseItems[ordinary])
	if token(release) != releaseToken {
		t.Fatal("a returning capability did not restore the same contents")
	}
	seedUnaffected("another device's capability change")

	// A revision between the list and the fetch: the old one is never served.
	if _, err := save(ordinary, ordinaryID, strings.Replace(ordinaryPayload, "Optional", "Required", 1)); err != nil {
		t.Fatal(err)
	}
	revised := requireListed(release, ordinary)
	if revised[ordinary] == releaseItems[ordinary] || token(release) == releaseToken || token(seed) == seedToken {
		t.Fatal("a revision did not change the effective contents")
	}
	dispatches(release, ordinary, revised[ordinary], 0)
	requireServed(release, ordinary, revised[ordinary])
	dispatches(release, ordinary, revised[ordinary], 1)
	dispatches(release, ordinary, releaseItems[ordinary], 1)
	requireServed(seed, ordinary, revised[ordinary])

	// Withdrawn is the same absence as withheld.
	if err := engine.Unassign(f.ctx, betaID, seed.enrolment); err != nil {
		t.Fatal(err)
	}
	requireAbsent(seed, beta)
	requireListed(seed, ordinary)
}

func TestSignedProtectedRelayFetchReturnsSelectedRevision(t *testing.T) {
	t.Parallel()
	const (
		relayID      = "com.example.network.relay"
		relayType    = "com.apple.configuration.network.relay"
		relayURL     = "https://relay.example.test/"
		headerValue  = "SYNTHETIC-SIGNED-FIXTURE"
		ordinaryID   = "com.example.app"
		ordinaryType = "com.apple.configuration.app.managed"
		ordinaryBody = `{"BundleID":"com.example.app","InstallBehavior":{"License":{"Assignment":"Device"}}}`
		capabilities = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["` + relayType + `","` + ordinaryType + `"]}}}},"Errors":[]}`
	)
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	engine := declarative.NewPostgresEngine(f.pool, false).WithProtectedValueCustody(f.manager)
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "ProductName": "iPhone16,2", "OSVersion": "27.0"}, 200)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "signed-relay"), 200)
	var enrolment uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	// Authenticate and TokenUpdate do not establish supervision.
	queries := mdmdb.New(f.pool)
	if err := queries.RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: f.channel, Supervised: pgtype.Bool{Valid: true}}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(f.ctx, enrolment, "signed relay fixture"); err != nil {
		t.Fatal(err)
	}

	// The transport addresses only the harness's loopback server. The relay URL
	// is inert declaration data; the fixture never applies it or contacts it.
	request := func(t *testing.T, endpoint, data string, wantStatus int) signedReply {
		t.Helper()
		message := map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": endpoint}
		if data != "" {
			message["Data"] = []byte(data)
		}
		reply := runSignedCheckin(f.ctx, graph.transport, message)
		if reply.err != nil || reply.status != wantStatus {
			t.Fatalf("signed %s: status=%d, want %d (transport error: %t)", endpoint, reply.status, wantStatus, reply.err != nil)
		}
		return reply
	}
	request(t, "status", capabilities, http.StatusOK)

	owner := reenrolmentOwner(t, &policyFixture{h: f.h, ctx: f.ctx})
	author := declarative.NewOperatorService(f.pool, audit.NewPostgresAppender(), false).WithProtectedValueCustody(f.manager)
	result, err := author.Save(f.ctx, owner, declarative.OperatorSaveRequest{
		DeclarationClass: "configuration", DeclarationType: relayType, Identifier: relayID,
		Payload:         []byte(`{"VisibleName":"Fixture relay","Relays":[{"HTTP3RelayURL":"` + relayURL + `"}]}`),
		EnrolmentIDs:    []string{enrolment.String()},
		ProtectedValues: []declarative.ProtectedValueInput{{Header: "Authorization", Value: headerValue}},
	}, "signed-relay-save-fixture")
	if err != nil || result.Status != 200 {
		t.Fatalf("Owner save failed: status=%d (service error: %t)", result.Status, err != nil)
	}
	var saved struct {
		DeclarationID uuid.UUID `json:"declarationId"`
	}
	if err := json.Unmarshal(result.Body, &saved); err != nil || saved.DeclarationID == uuid.Nil {
		t.Fatal("Owner save did not return a declaration ID")
	}
	selected, err := queries.GetMDMDeclarationOperatorRevision(f.ctx, pgtype.UUID{Bytes: saved.DeclarationID, Valid: true})
	if err != nil || selected.ServerToken == "" {
		t.Fatal("saved Relay revision did not have a readable server token")
	}
	if _, err := engine.Save(f.ctx, declarative.SaveRequest{
		DeclarationClass: "configuration", DeclarationType: ordinaryType, Identifier: ordinaryID,
		Payload: []byte(ordinaryBody), EnrolmentIDs: []uuid.UUID{enrolment},
	}); err != nil {
		t.Fatal(err)
	}

	readMetadata := func(t *testing.T, endpoint string, dst any) {
		t.Helper()
		body := request(t, endpoint, "", http.StatusOK).body
		// Detect disclosure without printing the response or any header value.
		text := string(body)
		if strings.Contains(text, `"AdditionalHTTPHeaderFields"`) ||
			strings.Contains(text, `"Authorization"`) ||
			strings.Contains(text, headerValue) ||
			strings.Contains(text, auditexport.ProtectedReferencePrefix) {
			t.Fatalf("signed %s disclosed protected Relay header material", endpoint)
		}
		if err := json.Unmarshal(body, dst); err != nil {
			t.Fatalf("signed %s did not return valid metadata", endpoint)
		}
	}
	readManifest := func(t *testing.T) declarative.Manifest {
		t.Helper()
		var manifest declarative.Manifest
		readMetadata(t, "declaration-items", &manifest)
		var tokens struct {
			SyncTokens struct{ DeclarationsToken string }
		}
		readMetadata(t, "tokens", &tokens)
		if manifest.DeclarationsToken == "" || tokens.SyncTokens.DeclarationsToken != manifest.DeclarationsToken {
			t.Fatal("signed tokens did not match the manifest")
		}
		return manifest
	}
	manifest := readManifest(t)
	listed := make(map[string]string)
	for _, item := range manifest.Declarations.Configurations {
		listed[item.Identifier] = item.ServerToken
	}
	if listed[relayID] != selected.ServerToken || listed[ordinaryID] == "" {
		t.Fatal("signed manifest did not list the saved relay revision and ordinary control")
	}
	requireDeclaration := func(t *testing.T, identifier, kind, payload string) {
		t.Helper()
		reply := request(t, "declaration/configuration/"+identifier, "", http.StatusOK)
		var got, want map[string]any
		if err := json.Unmarshal(reply.body, &got); err != nil || reply.contentType != "application/json" {
			t.Fatalf("signed declaration %s did not return JSON", identifier)
		}
		if err := json.Unmarshal([]byte(payload), &want); err != nil {
			t.Fatal("invalid expected declaration payload")
		}
		// Compare the whole document, including the exact header map, so no
		// internal reference or extra header can pass.
		expected := map[string]any{"Type": kind, "Identifier": identifier, "ServerToken": listed[identifier], "Payload": want}
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("signed declaration %s did not return the selected token and exact payload", identifier)
		}
	}
	requireDeclaration(t, relayID, relayType, `{"VisibleName":"Fixture relay","Relays":[{"HTTP3RelayURL":"`+relayURL+`","AdditionalHTTPHeaderFields":{"Authorization":"`+headerValue+`"}}]}`)
	requireDeclaration(t, ordinaryID, ordinaryType, ordinaryBody)

	t.Run("withdrawal", func(t *testing.T) {
		// Withdraw the assignment without saving a header-free revision.
		result, err := author.Unassign(f.ctx, owner, saved.DeclarationID.String(), enrolment.String(), "signed-relay-unassign-fixture")
		if err != nil || result.Status != http.StatusOK {
			t.Fatalf("Owner unassign failed: status=%d (service error: %t)", result.Status, err != nil)
		}
		reply := request(t, "declaration/configuration/"+relayID, "", http.StatusNotFound)
		if len(reply.body) != 0 {
			t.Fatal("withdrawn Relay did not return an empty body")
		}
		after := readManifest(t)
		want := manifest.Declarations
		want.Configurations = slices.DeleteFunc(slices.Clone(want.Configurations), func(item declarative.Item) bool {
			return item.Identifier == relayID
		})
		if !reflect.DeepEqual(after.Declarations, want) || after.DeclarationsToken == manifest.DeclarationsToken {
			t.Fatal("signed manifest did not rotate its token and remove only the Relay")
		}
		requireDeclaration(t, ordinaryID, ordinaryType, ordinaryBody)
	})
}

func TestSignedDeclarationDoesNotReadBackInlineBetaTokens(t *testing.T) {
	t.Parallel()
	const (
		kind    = "com.apple.configuration.softwareupdate.settings"
		legacy  = "com.example.old-update-settings"
		current = "com.example.update-settings"
		offer   = `{"Beta":{"ProgramEnrollment":"AlwaysOn","OfferPrograms":[{"Description":"Fixture","Token":"SYNTHETIC-BETA-OFFER"}]}}`
		require = `{"Beta":{"ProgramEnrollment":"AlwaysOn","RequireProgram":{"Description":"Fixture","Token":"SYNTHETIC-BETA-REQUIRE"}}}`
		block   = `{"Beta":{"ProgramEnrollment":"AlwaysOff"}}`
	)
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	engine := declarative.NewPostgresEngine(f.pool, false)
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "ProductName": "iPhone16,2", "OSVersion": "27.0"}, http.StatusOK)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "signed-beta"), http.StatusOK)
	if err := mdmdb.New(f.pool).RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: true, Valid: true}}); err != nil {
		t.Fatal(err)
	}
	var enrolment uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(f.ctx, enrolment, "beta readback fixture"); err != nil {
		t.Fatal(err)
	}
	status := []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["` + kind + `"]}}}},"Errors":[]}`)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status", "Data": status}, http.StatusOK)

	t.Run("operator-cannot-save-inline-credentials", func(t *testing.T) {
		owner := reenrolmentOwner(t, &policyFixture{h: f.h, ctx: f.ctx})
		author := declarative.NewOperatorService(f.pool, audit.NewPostgresAppender(), false)
		// Use one identifier per payload so neither request can be refused for
		// a conflict caused by the other one.
		for _, candidate := range []struct{ name, payload string }{{"offer", offer}, {"require", require}} {
			result, err := author.Save(f.ctx, owner, declarative.OperatorSaveRequest{
				DeclarationClass: "configuration", DeclarationType: kind, Identifier: "com.example.inline-" + candidate.name,
				Payload: []byte(candidate.payload), EnrolmentIDs: []string{enrolment.String()},
			}, "signed-beta-inline-"+candidate.name)
			if !errors.Is(err, declarative.ErrOperatorInvalidRequest) {
				t.Errorf("inline %s was not refused as invalid (status %d)", candidate.name, result.Status)
			}
		}
	})

	if _, err := engine.Save(f.ctx, declarative.SaveRequest{
		DeclarationClass: "configuration", DeclarationType: kind, Identifier: current,
		Payload: []byte(block), EnrolmentIDs: []uuid.UUID{enrolment},
	}); err != nil {
		t.Fatal("save non-secret beta policy:", err)
	}

	// Re-create an assigned revision left by the former generic writer. The
	// response still has to go through the real signed route and token trigger.
	id, revision := uuid.New(), uuid.New()
	if err := pgx.BeginFunc(f.ctx, f.h.MigrationPool(), func(tx pgx.Tx) error {
		for _, statement := range []struct {
			query string
			args  []any
		}{
			{`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration',$2,$3)`, []any{id, kind, legacy}},
			{`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3)`, []any{revision, id, offer}},
			{`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, []any{revision, id}},
			{`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, []any{uuid.New(), id, enrolment}},
		} {
			if _, err := tx.Exec(f.ctx, statement.query, statement.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal("seed historical inline declaration failed")
	}
	request := func(endpoint string) signedReply {
		return runSignedCheckin(f.ctx, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": endpoint})
	}
	assertRefused := func(t *testing.T) {
		t.Helper()
		reply := request("declaration/configuration/" + legacy)
		if reply.err != nil || reply.status != http.StatusNotFound || len(reply.body) != 0 {
			t.Errorf("historical beta fetch: status %d, %d response bytes, transport error %t; want empty 404", reply.status, len(reply.body), reply.err != nil)
		}
	}
	t.Run("direct-read", assertRefused)

	items := request("declaration-items")
	var manifest declarative.Manifest
	if items.err != nil || items.status != http.StatusOK || json.Unmarshal(items.body, &manifest) != nil {
		t.Fatalf("cannot read signed manifest, status %d", items.status)
	}
	var selectedToken string
	for _, item := range manifest.Declarations.Configurations {
		if item.Identifier == legacy {
			t.Error("manifest advertised an inline beta credential revision")
		}
		if item.Identifier == current {
			selectedToken = item.ServerToken
		}
	}
	if selectedToken == "" {
		t.Fatal("manifest did not list a revision of the non-secret policy")
	}
	t.Run("read-after-manifest", assertRefused)

	assertPolicy := func(t *testing.T) {
		t.Helper()
		reply := request("declaration/configuration/" + current)
		var got, want map[string]any
		if err := json.Unmarshal([]byte(block), &want); err != nil {
			t.Fatal("invalid expected policy")
		}
		expected := map[string]any{"Type": kind, "Identifier": current, "ServerToken": selectedToken, "Payload": want}
		if reply.err != nil || reply.status != http.StatusOK || json.Unmarshal(reply.body, &got) != nil || !reflect.DeepEqual(got, expected) {
			t.Fatalf("signed non-secret policy fetch did not match the exact listed revision, status %d", reply.status)
		}
	}
	assertPolicy(t)

	t.Run("retained-manifest-is-not-beta-authority", func(t *testing.T) {
		// Re-create metadata from before the refusal, with the real ServerToken
		// for the assigned inline revision. Remove supervision evidence so the
		// device read must use the retained manifest, not the current filter.
		var legacyToken string
		if err := f.pool.QueryRow(f.ctx, `SELECT server_token FROM mdm_declaration_revisions WHERE id=$1`, revision).Scan(&legacyToken); err != nil {
			t.Fatal(err)
		}
		retained := declarative.BuildManifest(declarative.Snapshot{
			Activations: manifest.Declarations.Activations,
			Configurations: append(slices.Clone(manifest.Declarations.Configurations),
				declarative.Item{Identifier: legacy, ServerToken: legacyToken}),
			Assets: manifest.Declarations.Assets, Management: manifest.Declarations.Management,
		})
		body, err := json.Marshal(retained)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(f.ctx, `UPDATE mdm_enrolment_declaration_manifests
SET manifest=$1, declarations_token=$2 WHERE enrolment_id=$3`, body, retained.DeclarationsToken, enrolment); err != nil {
			t.Fatal(err)
		}
		queries := mdmdb.New(f.pool)
		if err := queries.RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: f.channel}); err != nil {
			t.Fatal(err)
		}
		target, err := queries.GetMDMDeclarationManifestTarget(f.ctx, pgtype.UUID{Bytes: enrolment, Valid: true})
		if err != nil || target.Enrollment.Valid {
			t.Fatal("fixture did not remove current eligibility")
		}
		assertPolicy(t) // The retained exact non-secret revision is still readable.
		assertRefused(t)

		// The same Identifier with a new token is not authorised by the old
		// list. A fetch must not substitute the current non-secret revision.
		if _, err := f.h.MigrationPool().Exec(f.ctx, `WITH replacement AS (
INSERT INTO mdm_declaration_revisions (id,declaration_id,payload)
SELECT $1,id,$2::jsonb FROM mdm_declarations WHERE identifier=$3
RETURNING id,declaration_id
)
UPDATE mdm_declarations SET current_revision_id=replacement.id
FROM replacement WHERE mdm_declarations.id=replacement.declaration_id`, uuid.New(), `{"Beta":{"ProgramEnrollment":"Allowed"}}`, current); err != nil {
			t.Fatal("seed replacement declaration revision failed")
		}
		reply := request("declaration/configuration/" + current)
		if reply.err != nil || reply.status != http.StatusNotFound || len(reply.body) != 0 {
			t.Fatalf("fetch under a mismatched retained revision: status %d, %d response bytes, transport error %t; want empty 404", reply.status, len(reply.body), reply.err != nil)
		}
	})
}

// A re-enrolment starts a new authentication generation, so the device's
// capabilities are unknown until it reports them again. Reads and writes in
// that interval cannot introduce revisions that the device was not told about.
func TestSignedDeclarationReadsSurviveReenrolment(t *testing.T) {
	t.Parallel()
	const (
		identifier = "com.example.app"
		body       = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.app.managed","com.apple.configuration.management.status-subscriptions"]},"status-items":["device.operating-system.version"]}}},"Errors":[]}`
	)
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	engine := declarative.NewPostgresEngine(f.pool, false).WithStatusSubscriptionsEnabled(true)
	graph.service.WithDeclarativeEngine(engine)
	transport := graph.transport
	var enrolment uuid.UUID
	enrol := func() {
		t.Helper()
		requireSignedStatus(f.ctx, t, transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "ProductName": "iPhone16,2", "OSVersion": "26.0"}, 200)
		requireSignedStatus(f.ctx, t, transport, raceToken(t, f.channel, "reenrolment"), 200)
		// Authenticate and TokenUpdate do not establish supervision. Without it
		// the target, and not only the capabilities, would be unknown.
		if err := mdmdb.New(f.pool).RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: f.channel, Supervised: pgtype.Bool{Valid: true}}); err != nil {
			t.Fatal(err)
		}
		var id uuid.UUID
		if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if enrolment != uuid.Nil && id != enrolment {
			t.Fatal("re-enrolment replaced the enrolment")
		}
		enrolment = id
	}
	request := func(endpoint, data string) signedReply {
		t.Helper()
		message := map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": endpoint}
		if data != "" {
			message["Data"] = []byte(data)
		}
		reply := runSignedCheckin(f.ctx, transport, message)
		if reply.err != nil {
			t.Fatal(reply.err)
		}
		return reply
	}
	token := func() string {
		t.Helper()
		reply := request("tokens", "")
		var tokens struct {
			SyncTokens struct{ DeclarationsToken string }
		}
		if err := json.Unmarshal(reply.body, &tokens); err != nil || reply.status != 200 || tokens.SyncTokens.DeclarationsToken == "" {
			t.Fatalf("tokens = %d %s: %v", reply.status, reply.body, err)
		}
		return tokens.SyncTokens.DeclarationsToken
	}
	// state is everything a read could have withdrawn.
	state := func() string {
		t.Helper()
		var raw string
		if err := f.pool.QueryRow(f.ctx, `SELECT jsonb_build_object(
 'assignments',(SELECT jsonb_agg(declaration.identifier||revision.server_token ORDER BY declaration.identifier) FROM mdm_declaration_assignments assignment JOIN mdm_declarations declaration ON declaration.id=assignment.declaration_id JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id WHERE assignment.enrolment_id=$1),
 'manifest',(SELECT to_jsonb(manifest) FROM mdm_enrolment_declaration_manifests manifest WHERE enrolment_id=$1))::text`, enrolment).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	enrol()
	if err := engine.Enable(f.ctx, enrolment, "re-enrolment proof"); err != nil {
		t.Fatal(err)
	}
	if reply := request("status", body); reply.status != 200 {
		t.Fatalf("status report = %d", reply.status)
	}
	if _, err := engine.Save(f.ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.managed", Identifier: identifier, Payload: []byte(`{"BundleID":"com.example.app","InstallBehavior":{"License":{"Assignment":"Device"}}}`), EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		t.Fatal(err)
	}
	subscription := "com.brewmdm.status-subscriptions." + enrolment.String()
	endpoints := []string{"declaration/configuration/" + identifier, "declaration/configuration/" + subscription, "declaration/activation/" + subscription + ".activation"}
	wantToken, wantItems := token(), request("declaration-items", "")
	for _, listed := range []string{identifier, subscription, subscription + ".activation"} {
		if wantItems.status != 200 || !strings.Contains(string(wantItems.body), `"`+listed+`"`) {
			t.Fatalf("declaration-items = %d %s, want %s listed", wantItems.status, wantItems.body, listed)
		}
	}
	want := make([]string, len(endpoints))
	for position, endpoint := range endpoints {
		reply := request(endpoint, "")
		if reply.status != 200 {
			t.Fatalf("%s = %d before re-enrolment", endpoint, reply.status)
		}
		want[position] = string(reply.body)
	}
	before := state()
	generation := func() uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := f.pool.QueryRow(f.ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, f.channel).Scan(&id); err != nil || id == uuid.Nil {
			t.Fatalf("expected a current authentication generation: %v", err)
		}
		return id
	}
	previousGeneration := generation()

	// A new identity of the same profile lineage may take the channel over.
	transport, _ = issuedSuccessorTransport(t, f.h, graph.server, f.cert)
	enrol()
	if generation() == previousGeneration {
		t.Fatal("signed re-enrolment did not rotate the authentication generation")
	}
	// The single-declaration reads come first: none of them may rely on a
	// manifest read having left the stored manifest alone.
	for pass := range 2 {
		for position, endpoint := range endpoints {
			if reply := request(endpoint, ""); reply.status != 200 || string(reply.body) != want[position] {
				t.Fatalf("pass %d: %s = %d %s, want the revision the device already has", pass, endpoint, reply.status, reply.body)
			}
		}
		if got := token(); got != wantToken {
			t.Fatalf("pass %d: tokens read changed the declarations token to %s", pass, got)
		}
		if reply := request("declaration-items", ""); reply.status != 200 || string(reply.body) != string(wantItems.body) {
			t.Fatalf("pass %d: declaration-items = %d %s, want %s", pass, reply.status, reply.body, wantItems.body)
		}
	}
	if after := state(); after != before {
		t.Fatalf("reads after a re-enrolment changed the stored state:\n%s\nwant\n%s", after, before)
	}
	// The sweep of every minute runs long before the first report can arrive.
	if err := engine.ReconcileStatusSubscriptions(f.ctx); err != nil {
		t.Fatal(err)
	}
	if after := state(); after != before {
		t.Fatalf("a sweep before the first report changed the stored state:\n%s\nwant\n%s", after, before)
	}
	for position, endpoint := range endpoints {
		if reply := request(endpoint, ""); reply.status != 200 || string(reply.body) != want[position] {
			t.Fatalf("after the sweep: %s = %d %s, want the revision the device already has", endpoint, reply.status, reply.body)
		}
	}
	if reply := request("declaration-items", ""); token() != wantToken || reply.status != 200 || string(reply.body) != string(wantItems.body) {
		t.Fatalf("after the sweep: declaration-items = %d %s, want %s", reply.status, reply.body, wantItems.body)
	}

	// Write through the declaration owner before the new signer reports any
	// capabilities. The write is real, but cannot use the earlier generation's
	// advertisement to offer the new assignment or withdraw the old list.
	const newIdentifier = "com.example.app.pre-report"
	capabilities, err := mdmdb.New(f.pool).GetMDMEnrolmentDeclarativeCapabilities(f.ctx, pgtype.UUID{Bytes: enrolment, Valid: true})
	if err != nil || declarative.ParseClientCapabilities(capabilities).Known {
		t.Fatalf("fixture unexpectedly has current capabilities before the write: %v", err)
	}
	if _, err := engine.Save(f.ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.managed", Identifier: newIdentifier, Payload: []byte(`{"BundleID":"com.example.other","InstallBehavior":{"License":{"Assignment":"Device"}}}`), EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		t.Fatal(err)
	}
	for position, endpoint := range endpoints {
		if reply := request(endpoint, ""); reply.status != 200 || string(reply.body) != want[position] {
			t.Fatalf("after the pre-report write: %s = %d %s, want the exact listed revision", endpoint, reply.status, reply.body)
		}
	}
	if reply := request("declaration-items", ""); token() != wantToken || reply.status != 200 || string(reply.body) != string(wantItems.body) {
		t.Fatalf("pre-report write changed the signed manifest: %d %s", reply.status, reply.body)
	}
	if reply := request("declaration/configuration/"+newIdentifier, ""); reply.status != 404 || len(reply.body) != 0 {
		t.Fatalf("pre-report write made an unlisted declaration fetchable: %d", reply.status)
	}

	// A report of this generation is an observation again, and is acted on.
	if reply := request("status", strings.Replace(body, "com.apple.configuration.app.managed", "com.apple.configuration.management.test", 1)); reply.status != 200 {
		t.Fatalf("status report = %d", reply.status)
	}
	if reply := request(endpoints[0], ""); reply.status != 404 || len(reply.body) != 0 {
		t.Fatalf("%s = %d %s, want an empty 404", endpoints[0], reply.status, reply.body)
	}
	if token() == wantToken {
		t.Fatal("the first report of the new generation withdrew a declaration but kept the token")
	}
}
