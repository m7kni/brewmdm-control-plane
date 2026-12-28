package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// One fixture proves the three builder library reads (A2 library, A3 revision
// diff, A4 dependencies) against real storage: an operator declaration with two
// revisions assigned to two enrolments, one of which reports the current
// revision invalid; an activation, a certificate configuration and the asset it
// references; and authored profiles, one with a failed direct intent.
func TestMDMBuilderLibraryReadsServeStateRevisionsAndDependencies(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	auditor := seedDeclarationsReader(ctx, t, h, 0, "auditor")
	operator := seedDeclarationsReader(ctx, t, h, 1, "operator")
	read := builderReadServerHTTP(t, pool)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	readJSON := func(path string, into any) string {
		t.Helper()
		status, body := read(auditor, path, nil)
		if status != http.StatusOK || json.Unmarshal([]byte(body), into) != nil {
			t.Fatalf("%s status=%d body=%.300s", path, status, body)
		}
		return body
	}

	var empty builderread.Library
	readJSON(mdmBuilderLibraryPath, &empty)
	if empty.Status != "empty" || len(empty.Items) != 0 {
		t.Fatalf("empty library = %+v", empty)
	}

	// The asset is stored the way a saved asset declaration is: declaration,
	// then its immutable revision (tokens derived by trigger), then current.
	assetID, assetRevision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'asset','com.apple.asset.data','com.example.asset.ca')`, assetID)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"Reference":{"ContentType":"application/pkix-cert"}}'::jsonb)`, assetRevision, assetID)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, assetRevision, assetID)

	engine := declarative.NewPostgresEngine(pool, false)
	targets := []uuid.UUID{auditor.enrolment, operator.enrolment}
	passcodeID, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.passcode.settings", Identifier: "com.example.passcode", Payload: []byte(`{"MinimumLength":12,"RequirePasscode":true}`), EnrolmentIDs: targets})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationID: passcodeID, DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.passcode.settings", Identifier: "com.example.passcode", Payload: []byte(`{"MinimumLength":14,"RequirePasscode":true,"MaximumInactivityInMinutes":10}`), EnrolmentIDs: targets}); err != nil {
		t.Fatal(err)
	}
	certificateID, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.security.certificate", Identifier: "com.example.certificate", Payload: []byte(`{"CredentialAssetReference":"com.example.asset.ca"}`), EnrolmentIDs: targets})
	if err != nil {
		t.Fatal(err)
	}
	activationID, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.activation", Payload: []byte(`{"StandardConfigurations":["com.example.passcode","com.example.certificate"]}`), EnrolmentIDs: []uuid.UUID{operator.enrolment}})
	if err != nil {
		t.Fatal(err)
	}

	// A second activation lists a dangling identifier and a value that is not
	// identifier-shaped; the latter must never be echoed.
	sqlActivation, sqlActivationRevision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'activation','com.apple.activation.simple','com.example.activation.sql')`, sqlActivation)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"StandardConfigurations":["com.example.passcode","com.example.missing","not an identifier: hunter2","barewordsecret"]}'::jsonb)`, sqlActivationRevision, sqlActivation)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, sqlActivationRevision, sqlActivation)

	// Authored profiles: one with a failed direct intent and a failed removal
	// on another enrolment, one never assigned, one whose only target still
	// runs an older body than the newest authored one, and a layer-compiled
	// unit that is not a library configuration.
	failedProfile, idleProfile, compiled, oldWiFi, newWiFi := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.pppc',$2,'Zoom screen recording',$3,$4,ARRAY['com.apple.TCC.configuration-profile-policy'],'raw_upload')`, failedProfile, uuid.New(), []byte("private-raw-profile-body"), bytes.Repeat([]byte{0xab}, 32))
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.idle',$2,$3,$4,ARRAY['com.apple.wifi.managed'],'raw_upload')`, idleProfile, uuid.New(), []byte("idle-raw-profile-body"), bytes.Repeat([]byte{0xcd}, 32))
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.brewmdm.layer.pppc',$2,$3,$4,ARRAY['com.apple.TCC.configuration-profile-policy'],'layer_compiled')`, compiled, uuid.New(), []byte("compiled-raw-profile-body"), bytes.Repeat([]byte{0xef}, 32))
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,created_at) VALUES($1,'com.example.wifi',$2,$3,$4,ARRAY['com.apple.wifi.managed'],'raw_upload',clock_timestamp()-interval '1 hour')`, oldWiFi, uuid.New(), []byte("old-wifi-body"), bytes.Repeat([]byte{0x11}, 32))
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.wifi',$2,$3,$4,ARRAY['com.apple.wifi.managed'],'raw_upload')`, newWiFi, uuid.New(), []byte("new-wifi-body"), bytes.Repeat([]byte{0x22}, 32))
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.pppc',$3,true,'declarative','declarative_eligible',$4,1,'failed')`, uuid.New(), auditor.enrolment, failedProfile, bytes.Repeat([]byte{3}, 32))
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.pppc',NULL,false,'declarative','declarative_eligible',$3,1,'failed')`, uuid.New(), operator.enrolment, bytes.Repeat([]byte{4}, 32))
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.wifi',$3,$3,true,'declarative','declarative_eligible',$4,1,'effective')`, uuid.New(), auditor.enrolment, oldWiFi, bytes.Repeat([]byte{5}, 32))
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.wifi',$3,$4,true,'declarative','declarative_eligible',$5,1,'effective')`, uuid.New(), operator.enrolment, newWiFi, oldWiFi, bytes.Repeat([]byte{7}, 32))
	// The PPPC editor writes one body per enrolment under one identifier: each
	// target applied its OWN desired body, so both are current, never stale.
	editorA, editorB := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,created_at) VALUES($1,'com.example.pppc.editor',$2,$3,$4,ARRAY['com.apple.TCC.configuration-profile-policy'],'editor_pppc',clock_timestamp()-interval '1 hour')`, editorA, uuid.New(), []byte("editor-body-a"), bytes.Repeat([]byte{0x33}, 32))
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.pppc.editor',$2,$3,$4,ARRAY['com.apple.TCC.configuration-profile-policy'],'editor_pppc')`, editorB, uuid.New(), []byte("editor-body-b"), bytes.Repeat([]byte{0x44}, 32))
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.pppc.editor',$3,$3,true,'declarative','declarative_eligible',$4,1,'effective')`, uuid.New(), auditor.enrolment, editorA, bytes.Repeat([]byte{8}, 32))
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.pppc.editor',$3,$3,true,'declarative','declarative_eligible',$4,1,'effective')`, uuid.New(), operator.enrolment, editorB, bytes.Repeat([]byte{9}, 32))

	// The auditor's enrolment reports the CURRENT passcode revision invalid;
	// the operator's enrolment has reported nothing.
	var currentToken string
	if err := pool.QueryRow(ctx, `SELECT r.server_token FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, passcodeID).Scan(&currentToken); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, auditor.enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	// A report is current evidence only under the device's current, non-NULL
	// authentication generation (BMC-0403), so the device gets one first.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, auditor.enrolment, auditor.session.UserID); err != nil {
		t.Fatal(err)
	}
	signerDER := seedCanonicalStatusSigner(ctx, t, h, channel)
	// The report repeats the identifier: the LAST entry wins, as on the device
	// Declarations tab, so the earlier matched entry must not mask the invalid one.
	report := fmt.Sprintf(`{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"com.example.passcode","server-token":%q,"active":true,"valid":"valid"},{"identifier":"com.example.passcode","server-token":%q,"active":false,"valid":"invalid"}]}},"Errors":[],"FullReport":true}`, currentToken, currentToken)
	if _, err := engine.Serve(ctx, declarative.Request{SignerCertificateDER: signerDER, EnrolmentID: auditor.enrolment, Channel: mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status", Data: []byte(report)}); err != nil {
		t.Fatal(err)
	}

	var passcodeRevision, certificateRevision string
	if err := pool.QueryRow(ctx, `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, passcodeID).Scan(&passcodeRevision); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, certificateID).Scan(&certificateRevision); err != nil {
		t.Fatal(err)
	}
	// No response may carry a server token: it is an unsalted digest over the
	// payload text, so exposing it to fleet.read is a value-guessing oracle.
	noToken := func(name, body string) {
		t.Helper()
		if strings.Contains(body, currentToken) || strings.Contains(body, "serverToken") || strings.Contains(body, "server-token") {
			t.Fatalf("%s exposes a server token: %.300s", name, body)
		}
	}

	// A2: one list, both families, worst first, counts per state, no bodies.
	var library libraryRead
	body := readJSON(mdmBuilderLibraryPath, &library)
	noToken("library", body)
	assertClosedMembers(t, "library", body, []string{"items", "readAt", "status"})
	for _, secret := range []string{"private-raw-profile-body", "MinimumLength", "CredentialAssetReference", `"payload"`, "com.brewmdm.layer.pppc", strings.Repeat("ab", 32)} {
		if strings.Contains(body, secret) {
			t.Fatalf("library leaked %q: %s", secret, body)
		}
	}
	byIdentifier := map[string]libraryItemRead{}
	for _, item := range library.Items {
		byIdentifier[item.Identifier] = item
	}
	if library.Status != "complete" || len(library.Items) != 9 || len(byIdentifier) != 9 {
		t.Fatalf("library = %+v", library)
	}
	passcode := byIdentifier["com.example.passcode"]
	if passcode.Kind != "declaration" || passcode.ID != passcodeID.String() || passcode.RevisionID != passcodeRevision || passcode.RevisionCount != 2 ||
		passcode.Targets != (targetsRead{Total: 2, Warn: 1, Fail: 1}) || passcode.Worst != builderread.StatusFail || passcode.LayerAssignments != nil {
		t.Fatalf("passcode = %+v", passcode)
	}
	if item := byIdentifier["com.example.certificate"]; item.RevisionID != certificateRevision || item.Targets != (targetsRead{Total: 2, Warn: 2}) || item.Worst != builderread.StatusWarn {
		t.Fatalf("certificate = %+v", item)
	}
	if item := byIdentifier["com.example.activation"]; item.Targets != (targetsRead{Total: 1, Warn: 1}) || item.Worst != builderread.StatusWarn {
		t.Fatalf("activation = %+v", item)
	}
	for _, identifier := range []string{"com.example.asset.ca", "com.example.idle", "com.example.activation.sql"} {
		if item := byIdentifier[identifier]; item.Targets.Total != 0 || item.Worst != builderread.StatusInfo {
			t.Fatalf("%s = %+v", identifier, item)
		}
	}
	// Fail counts desired targets only (ok+warn+fail <= total); the failed
	// removal is a withdrawal still in flight.
	pppc := byIdentifier["com.example.pppc"]
	if pppc.Kind != "profile" || pppc.Class != "profile" || pppc.Name == nil || *pppc.Name != "Zoom screen recording" || pppc.ID != failedProfile.String() || pppc.RevisionID != failedProfile.String() ||
		pppc.Targets != (targetsRead{Total: 1, Fail: 1, Withdrawing: 1}) || pppc.Worst != builderread.StatusFail || pppc.LayerAssignments == nil || pppc.LayerAssignments.Groups != 0 || pppc.LayerAssignments.Devices != 0 {
		t.Fatalf("pppc = %+v", pppc)
	}
	// Staleness is per target: applied body versus that target's OWN desired
	// body. The wifi target applied its desired older body (OK, although a
	// newer authored body exists); the other applied a body it no longer wants.
	if item := byIdentifier["com.example.wifi"]; item.RevisionID != newWiFi.String() || item.RevisionCount != 2 || item.Targets != (targetsRead{Total: 2, OK: 1, Warn: 1}) || item.Worst != builderread.StatusWarn {
		t.Fatalf("wifi = %+v", item)
	}
	if item := byIdentifier["com.example.pppc.editor"]; item.Targets != (targetsRead{Total: 2, OK: 2}) || item.Worst != builderread.StatusOK {
		t.Fatalf("per-enrolment editor profile = %+v", item)
	}
	for _, item := range library.Items {
		if item.Targets.OK+item.Targets.Warn+item.Targets.Fail > item.Targets.Total {
			t.Fatalf("%s counts exceed total: %+v", item.Identifier, item.Targets)
		}
	}
	for index := 1; index < len(library.Items); index++ {
		order := map[string]int{builderread.StatusFail: 0, builderread.StatusWarn: 1, builderread.StatusOK: 2, builderread.StatusInfo: 3, builderread.StatusRetired: 4}
		if order[library.Items[index-1].Worst] > order[library.Items[index].Worst] {
			t.Fatalf("library is not worst first: %+v", library.Items)
		}
	}

	// A3: revisions newest first (so truncation keeps the current one) with
	// device-reported evidence, and a key-path diff between two revision ids.
	revisionsPath := "/api/v1/mdm/builder/declarations/" + passcodeID.String() + "/revisions"
	var revisions revisionsRead
	body = readJSON(revisionsPath, &revisions)
	noToken("revisions", body)
	assertClosedMembers(t, "revisions", body, []string{"declaration", "revisions", "status"})
	if revisions.Status != "complete" || len(revisions.Revisions) != 2 || !revisions.Revisions[0].Current || revisions.Revisions[1].Current ||
		revisions.Revisions[0].ID != passcodeRevision || revisions.Revisions[0].Ordinal != 2 || revisions.Revisions[1].Ordinal != 1 ||
		revisions.Revisions[0].ReportedTargets != 1 || revisions.Revisions[1].ReportedTargets != 0 {
		t.Fatalf("revisions = %s", body)
	}
	var revisionMembers struct {
		Revisions []map[string]json.RawMessage `json:"revisions"`
	}
	if err := json.Unmarshal([]byte(body), &revisionMembers); err != nil || len(revisionMembers.Revisions[0]) != 6 {
		t.Fatalf("revision members = %s", body)
	}
	firstRevision := revisions.Revisions[1].ID
	var diff diffRead
	body = readJSON(revisionsPath+"/"+firstRevision+"/diff/"+passcodeRevision, &diff)
	noToken("diff", body)
	assertClosedMembers(t, "diff", body, []string{"changes", "declaration", "from", "to", "truncated"})
	if len(diff.Changes) != 2 || diff.Truncated || diff.From.ID != firstRevision || diff.To.ID != passcodeRevision ||
		diff.Changes[0].Path != "MaximumInactivityInMinutes" || diff.Changes[0].Change != "added" || diff.Changes[0].FromKind != nil || *diff.Changes[0].ToKind != "number" ||
		diff.Changes[1].Path != "MinimumLength" || diff.Changes[1].Change != "changed" || *diff.Changes[1].FromKind != "number" {
		t.Fatalf("diff = %s", body)
	}
	var refMembers struct {
		From map[string]json.RawMessage `json:"from"`
	}
	if err := json.Unmarshal([]byte(body), &refMembers); err != nil || len(refMembers.From) != 2 {
		t.Fatalf("diff side members = %s", body)
	}
	// Every change is exactly path, keys, change and the two kinds: no value.
	var raw struct {
		Changes []map[string]json.RawMessage `json:"changes"`
	}
	if err := json.Unmarshal([]byte(body), &raw); err != nil || len(raw.Changes) != 2 {
		t.Fatalf("raw changes = %s", body)
	}
	for _, change := range raw.Changes {
		if len(change) != 5 || change["path"] == nil || change["keys"] == nil || change["change"] == nil || change["fromKind"] == nil || change["toKind"] == nil {
			t.Fatalf("change members = %v", change)
		}
	}

	// A4: both directions, catalogue-derived asset references, dangling
	// identifiers kept only when identifier-shaped.
	dependencies := func(id uuid.UUID) (dependenciesRead, string) {
		var result dependenciesRead
		body := readJSON("/api/v1/mdm/builder/declarations/"+id.String()+"/dependencies", &result)
		noToken("dependencies", body)
		assertClosedMembers(t, "dependencies", body, []string{"activatedBy", "activates", "assets", "declaration", "omittedReferences", "referencedBy", "status"})
		return result, body
	}
	if got, _ := dependencies(passcodeID); len(got.ActivatedBy) != 2 || got.ActivatedBy[0].Identifier != "com.example.activation" || *got.ActivatedBy[0].DeclarationID != activationID.String() || got.ActivatedBy[1].Identifier != "com.example.activation.sql" || len(got.Assets) != 0 {
		t.Fatalf("passcode dependencies = %+v", got)
	}
	if got, _ := dependencies(activationID); len(got.Activates) != 2 || got.Activates[0].Identifier != "com.example.certificate" || got.Activates[1].Identifier != "com.example.passcode" || *got.Activates[1].DeclarationID != passcodeID.String() || got.OmittedReferences != 0 {
		t.Fatalf("activation dependencies = %+v", got)
	}
	if got, body := dependencies(sqlActivation); len(got.Activates) != 2 || got.Activates[0].Identifier != "com.example.missing" || got.Activates[0].DeclarationID != nil || got.Activates[1].Identifier != "com.example.passcode" || got.OmittedReferences != 2 || strings.Contains(body, "hunter2") || strings.Contains(body, "barewordsecret") {
		t.Fatalf("dangling dependencies = %s", body)
	}
	if got, _ := dependencies(certificateID); len(got.Assets) != 1 || got.Assets[0].Identifier != "com.example.asset.ca" || *got.Assets[0].DeclarationID != assetID.String() || *got.Assets[0].Class != "asset" {
		t.Fatalf("certificate dependencies = %+v", got)
	}
	if got, _ := dependencies(assetID); len(got.ReferencedBy) != 1 || got.ReferencedBy[0].Identifier != "com.example.certificate" {
		t.Fatalf("asset dependencies = %+v", got)
	}

	// BMC-0403: after a wipe and re-enrolment the auditor's device carries a new
	// authentication generation, so its earlier report proves nothing about the
	// current one. The invalid entry must stop counting as a failure (the target
	// is pending again) and the current revision loses its reported target.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	var reenrolled libraryRead
	readJSON(mdmBuilderLibraryPath, &reenrolled)
	for _, item := range reenrolled.Items {
		if item.Identifier == "com.example.passcode" && (item.Targets != (targetsRead{Total: 2, Warn: 2}) || item.Worst != builderread.StatusWarn) {
			t.Fatalf("earlier-generation report still classified: passcode = %+v", item)
		}
	}
	var reenrolledRevisions revisionsRead
	readJSON(revisionsPath, &reenrolledRevisions)
	if len(reenrolledRevisions.Revisions) != 2 || reenrolledRevisions.Revisions[0].ReportedTargets != 0 || reenrolledRevisions.Revisions[1].ReportedTargets != 0 {
		t.Fatalf("earlier-generation report still counted on revisions: %+v", reenrolledRevisions)
	}

	// 404 and 400 shapes. A revision id of ANOTHER declaration is refused.
	for path, want := range map[string]int{
		revisionsPath + "/" + firstRevision + "/diff/" + uuid.NewString():                         404,
		revisionsPath + "/" + firstRevision + "/diff/" + certificateRevision:                      404,
		revisionsPath + "/" + certificateRevision + "/diff/" + passcodeRevision:                   404,
		revisionsPath + "/" + firstRevision + "/diff/" + strings.ToUpper(passcodeRevision):        400,
		revisionsPath + "/" + firstRevision + "/diff/" + currentToken:                             400,
		revisionsPath + "/" + firstRevision + "/diff/short":                                       400,
		"/api/v1/mdm/builder/declarations/" + uuid.NewString() + "/revisions":                     404,
		"/api/v1/mdm/builder/declarations/" + uuid.NewString() + "/dependencies":                  404,
		"/api/v1/mdm/builder/declarations/" + strings.ToUpper(passcodeID.String()) + "/revisions": 400,
		"/api/v1/mdm/builder/declarations/not-a-uuid/dependencies":                                400,
	} {
		if status, body := read(auditor, path, nil); status != want || strings.Contains(body, `"changes"`) || strings.Contains(body, `"revisions"`) {
			t.Errorf("%s status=%d want %d body=%.200s", path, status, want, body)
		}
	}
	// Server-derived declarations are not library configurations.
	derived, derivedRevision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($1,'configuration','com.apple.configuration.legacy','com.brewmdm.profile.derived-test','profile_route')`, derived)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"ProfileURL":"https://example.test/p"}'::jsonb)`, derivedRevision, derived)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, derivedRevision, derived)
	for _, suffix := range []string{"/revisions", "/dependencies"} {
		if status, _ := read(auditor, "/api/v1/mdm/builder/declarations/"+derived.String()+suffix, nil); status != 404 {
			t.Fatalf("derived declaration %s status=%d", suffix, status)
		}
	}
	if _, body := read(auditor, mdmBuilderLibraryPath, nil); strings.Contains(body, "derived-test") {
		t.Fatal("library lists a server-derived declaration")
	}

	// Owner header contracts and authority, on every new route, with exact
	// statuses: transport refusals are 400 before authentication, CSRF and
	// session failures are 401, and a live session whose persisted authority no
	// longer grants fleet.read is 403.
	paths := []string{mdmBuilderLibraryPath, revisionsPath, revisionsPath + "/" + firstRevision + "/diff/" + passcodeRevision, "/api/v1/mdm/builder/declarations/" + passcodeID.String() + "/dependencies"}
	for _, path := range paths {
		for name, tc := range map[string]struct {
			alter func(*http.Request)
			want  int
		}{
			"missing csrf":    {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
			"wrong csrf":      {func(r *http.Request) { r.Header.Set("X-CSRF-Token", "not-the-cookie-value") }, 401},
			"foreign origin":  {func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") }, 400},
			"cross-site":      {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 400},
			"content type":    {func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, 400},
			"idempotency key": {func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-a-read-header-at-all") }, 400},
			"query":           {func(r *http.Request) { r.URL.RawQuery = "kind=profile" }, 400},
		} {
			if status, body := read(auditor, path, tc.alter); status != tc.want || strings.Contains(body, `"items"`) || strings.Contains(body, `"declaration"`) {
				t.Errorf("%s %s status=%d want %d body=%.200s", path, name, status, tc.want, body)
			}
		}
		if status, body := read(mountedSyncIdentity{}, path, nil); status != 401 || strings.Contains(body, `"declaration"`) || strings.Contains(body, `"items"`) {
			t.Errorf("%s unauthenticated status=%d body=%.200s", path, status, body)
		}
		if status, _ := read(operator, path, nil); status != 200 {
			t.Errorf("%s operator status=%d", path, status)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET state='disabled' WHERE id=$1`, auditor.session.UserID); err != nil {
		t.Fatal(err)
	}
	// Session authorisation already refuses a disabled user: exactly 401.
	for _, path := range paths {
		if status, body := read(auditor, path, nil); status != 401 || strings.Contains(body, `"items"`) || strings.Contains(body, `"declaration"`) {
			t.Errorf("%s disabled user status=%d want 401 body=%.200s", path, status, body)
		}
	}
	// Every role grants fleet.read, so the 403 branch is the window after the
	// browser session check passes and before persisted authority is
	// re-resolved. A session authoriser that still vouches for the disabled
	// user stands in for that window: the read must refuse with exactly 403.
	stale := chi.NewRouter()
	staleRoutes := mdmBuilderRoutes{config: MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin}, browser: ownerEnrollmentRoutes{sessions: staleSessionAuthoriser{session: auditor.session}, expectedOrigin: ownerEnrollmentTestOrigin}}
	staleRoutes.mountLibraryReads(stale)
	staleServer := httptest.NewTLSServer(stale)
	t.Cleanup(staleServer.Close)
	for _, path := range paths {
		status, body := declarationsReadHTTP(t, staleServer, auditor, func(r *http.Request) { r.URL.Path = path })
		if status != 403 || strings.Contains(body, `"items"`) || strings.Contains(body, `"declaration"`) {
			t.Errorf("%s session without fleet.read status=%d want 403 body=%.200s", path, status, body)
		}
	}
}

func TestMDMBuilderPaletteSearchFindsConfigurationBeyondLibraryCap(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startMDMDeclarationSyncHarness(t)
	pool := h.ApplicationPool()
	auditor := seedDeclarationsReader(ctx, t, h, 0, "auditor")
	read := builderReadServerHTTP(t, pool)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const profiles = `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,created_at) `
	exec(profiles+`SELECT gen_random_uuid(),'com.example.a.'||i,gen_random_uuid(),'Browse filler',decode('00','hex'),decode(repeat('ab',32),'hex'),ARRAY['com.apple.wifi.managed'],'raw_upload',clock_timestamp()
		FROM generate_series(1,$1) AS i`, builderread.MaximumLibraryItems)
	late, declaration, revision := uuid.New(), uuid.New(), uuid.New()
	exec(profiles+`VALUES
		($1,'com.example.z.late',gen_random_uuid(),'Lab_% network',decode('01','hex'),decode(repeat('ab',32),'hex'),ARRAY['com.apple.wifi.managed'],'raw_upload',clock_timestamp()),
		(gen_random_uuid(),'com.example.z.late',gen_random_uuid(),'Old-only match',decode('02','hex'),decode(repeat('cd',32),'hex'),ARRAY['com.apple.wifi.managed'],'raw_upload',clock_timestamp()-interval '1 hour'),
		(gen_random_uuid(),'com.example.z.decoy',gen_random_uuid(),'LabXY network',decode('03','hex'),decode(repeat('ef',32),'hex'),ARRAY['com.apple.wifi.managed'],'raw_upload',clock_timestamp())`, late)
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,display_name) VALUES($1,'configuration','com.apple.configuration.passcode.settings','com.example.z.declaration','Lab_% passcode')`, declaration)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"MinimumLength":12}'::jsonb)`, revision, declaration)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, revision, declaration)

	if status, body := read(auditor, mdmBuilderLibraryPath, nil); status != http.StatusOK || strings.Contains(body, late.String()) {
		t.Fatalf("browse must succeed and exclude the later profile, status %d", status)
	}
	search := func(identity mountedSyncIdentity, query string, change func(*http.Request)) (int, string) {
		body, err := json.Marshal(map[string]string{"search": query})
		if err != nil {
			t.Fatal(err)
		}
		return read(identity, "/api/v1/mdm/builder/library/search", func(r *http.Request) {
			r.Method = http.MethodPost
			r.Header.Set("Origin", ownerEnrollmentTestOrigin)
			r.Header.Set("Content-Type", "application/json")
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			if change != nil {
				change(r)
			}
		})
	}
	status, body := search(auditor, "  laB_%  ", nil)
	if status != http.StatusOK {
		t.Fatalf("search for a later-page configuration = %d, want 200", status)
	}
	var matches struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(body), &matches); err != nil || matches.Truncated || len(matches.Items) != 2 || matches.Items[0].ID != late.String() || matches.Items[1].ID != declaration.String() {
		t.Fatalf("search did not return exactly the current literal matches: %s", body)
	}
	if strings.Contains(body, "MinimumLength") || strings.Contains(body, "rawProfile") {
		t.Fatal("search returned configured values")
	}
	for _, id := range []uuid.UUID{late, declaration} {
		status, body := read(auditor, mdmBuilderLibraryPath, func(r *http.Request) {
			r.URL.RawQuery = "configurationId=" + id.String()
		})
		var detail builderread.Library
		if status != http.StatusOK || json.Unmarshal([]byte(body), &detail) != nil || len(detail.Items) != 1 || detail.Items[0].ID != id.String() {
			t.Fatalf("exact configuration read should open only the result, status %d", status)
		}
	}
	if status, body := search(auditor, "Old-only match", nil); status != http.StatusOK || !strings.Contains(body, `"items":[]`) {
		t.Fatalf("old revision search = %d %s", status, body)
	}
	if status, _ := search(auditor, "Lab_%", func(r *http.Request) { r.URL.RawQuery = "search=fixture" }); status != http.StatusBadRequest {
		t.Fatalf("URL search status = %d, want 400", status)
	}
	if status, _ := search(auditor, "Lab_%", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); status != http.StatusUnauthorized {
		t.Fatalf("missing CSRF status = %d, want 401", status)
	}
	if status, body := search(mountedSyncIdentity{}, "Lab_%", nil); status != http.StatusUnauthorized || strings.Contains(body, late.String()) {
		t.Fatalf("anonymous search status = %d, want 401 without results", status)
	}
	if status, body := search(auditor, "Browse filler", nil); status != http.StatusOK || !strings.Contains(body, `"truncated":true`) {
		t.Fatalf("broad search did not signal its result cap, status = %d", status)
	}

	groupReader := seedDeclarationsReader(ctx, t, h, 1, "auditor")
	role := uuid.New()
	exec(`WITH added AS (
		INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
		VALUES($1,'Fixture Palette Group Reader',1,$2,now(),$2,now()) RETURNING id
	), granted AS (
		INSERT INTO custom_role_capabilities(role_id,capability) SELECT id,$3 FROM added RETURNING role_id
	) UPDATE access_assignments SET role='custom',custom_role_id=granted.role_id FROM granted WHERE user_id=$4`, role, auditor.session.UserID, authz.DeviceGroupsRead, groupReader.session.UserID)
	if status, body := search(groupReader, "Lab_%", nil); status != http.StatusForbidden || strings.Contains(body, late.String()) {
		t.Fatalf("group-only search status = %d, want 403 without results", status)
	}
}

type staleSessionAuthoriser struct{ session auth.Session }

func (stale staleSessionAuthoriser) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return stale.session, nil
}

// Test-local mirrors of the wire contract, so a contract drift fails here
// rather than following the Go types silently.
type targetsRead struct {
	Total       int64 `json:"total"`
	OK          int64 `json:"ok"`
	Warn        int64 `json:"warn"`
	Fail        int64 `json:"fail"`
	Withdrawing int64 `json:"withdrawing"`
}
type layerRead struct {
	Groups     int64    `json:"groups"`
	Devices    int64    `json:"devices"`
	GroupNames []string `json:"groupNames"`
	GroupIDs   []string `json:"groupIds"`
}
type libraryItemRead struct {
	Kind              string      `json:"kind"`
	ID                string      `json:"id"`
	Identifier        string      `json:"identifier"`
	Name              *string     `json:"name"`
	Class             string      `json:"class"`
	RevisionID        string      `json:"revisionId"`
	RevisionCount     int64       `json:"revisionCount"`
	Targets           targetsRead `json:"targets"`
	LayerAssignments  *layerRead  `json:"layerAssignments"`
	StandingPlatforms []string    `json:"standingPlatforms"`
	Worst             string      `json:"worst"`
}
type libraryRead struct {
	Status string            `json:"status"`
	Items  []libraryItemRead `json:"items"`
}
type revisionRead struct {
	Ordinal         int    `json:"ordinal"`
	ID              string `json:"id"`
	Current         bool   `json:"current"`
	ReportedTargets int64  `json:"reportedTargets"`
}
type revisionsRead struct {
	Status    string         `json:"status"`
	Revisions []revisionRead `json:"revisions"`
}
type changeRead struct {
	Path     string  `json:"path"`
	Change   string  `json:"change"`
	FromKind *string `json:"fromKind"`
	ToKind   *string `json:"toKind"`
}
type diffRead struct {
	From struct {
		ID string `json:"id"`
	} `json:"from"`
	To struct {
		ID string `json:"id"`
	} `json:"to"`
	Changes   []changeRead `json:"changes"`
	Truncated bool         `json:"truncated"`
}
type referenceRead struct {
	Identifier    string  `json:"identifier"`
	DeclarationID *string `json:"declarationId"`
	Class         *string `json:"class"`
}
type dependenciesRead struct {
	ActivatedBy       []referenceRead `json:"activatedBy"`
	Activates         []referenceRead `json:"activates"`
	Assets            []referenceRead `json:"assets"`
	ReferencedBy      []referenceRead `json:"referencedBy"`
	OmittedReferences int             `json:"omittedReferences"`
}

func TestMDMBuilderLibraryReadsStandingProfileGroups(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	auditor := seedDeclarationsReader(ctx, t, h, 0, "auditor")
	fleetReader := seedDeclarationsReader(ctx, t, h, 1, "auditor")
	groupReader := seedDeclarationsReader(ctx, t, h, 2, "auditor")
	phone := seedDeclarationsReader(ctx, t, h, 3, "auditor")
	tablet := seedDeclarationsReader(ctx, t, h, 4, "auditor")
	actor, session := auditor.session.UserID, auditor.session.ID
	// The schema owner seeds the rows, because only it can free a claim slot.
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	assignRole := func(reader mountedSyncIdentity, name string, capability authz.Capability) {
		roleID := uuid.New()
		exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
VALUES($1,$2,1,$3,now(),$3,now())`, roleID, name, actor)
		exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, capability)
		exec(`UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, reader.session.UserID, roleID)
	}
	assignRole(fleetReader, "Fixture Fleet Reader", authz.FleetRead)
	assignRole(groupReader, "Fixture Group Reader", authz.DeviceGroupsRead)
	exec(`UPDATE mdm_devices d SET platform='ios',model_family=CASE WHEN e.id=$1 THEN 'iPhone' ELSE 'iPad' END,operating_system='iOS'
FROM mdm_enrolments e WHERE d.device_channel_id=e.device_channel_id AND e.id IN ($1,$2)`, phone.enrolment, tablet.enrolment)
	profile := func(identifier string, body string, newest bool, payloads ...string) uuid.UUID {
		id := uuid.New()
		if len(payloads) == 0 {
			payloads = []string{"com.apple.wifi.managed"}
		}
		exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,created_at)
VALUES($1,$2,$3,$4,sha256($4),$5,'raw_upload',now()-CASE WHEN $6 THEN interval '0' ELSE interval '1 hour' END)`, id, identifier, uuid.New(), []byte(body), payloads, newest)
		return id
	}
	old := profile("com.example.wifi", "older wifi", false)
	current := profile("com.example.wifi", "newer wifi", true)
	idle := profile("com.example.idle", "idle", true)
	other := profile("com.example.other", "other", true)
	mixed := profile("com.example.mixed", "wi-fi and login window", true, "com.apple.wifi.managed", "com.apple.loginwindow")
	group := func(name string, id uuid.UUID) uuid.UUID {
		exec(`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,2,$3,now(),now())`, id, name, actor)
		exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
VALUES($1,1,'Original group name',sha256(''::bytea),$3,now(),NULL), ($1,2,$2,sha256(''::bytea),$3,now(),1)`, id, name, actor)
		return id
	}
	claim := func(group, profile uuid.UUID, retracted bool) uuid.UUID {
		id := uuid.New()
		revision := 1
		if retracted {
			revision = 2
		}
		exec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
VALUES($1,'profile','group',$2,'Assignment title',$3,$4,now())`, id, group, revision, actor)
		exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,1,'claim',$2,$3,$4,sha256(uuid_send($1)),sha256(''::bytea),now())`, id, profile, actor, session)
		if retracted {
			exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,2,'retracted',$2,$3,sha256(uuid_send($1)||'retracted'::bytea),sha256(''::bytea),now())`, id, actor, session)
		}
		return id
	}
	// ID order is the reverse of display order. The console must be able to
	// open the right group even when names and IDs would sort differently.
	engineering := group("Engineering", uuid.MustParse("22222222-2222-4222-8222-222222222222"))
	support := group("Support", uuid.MustParse("11111111-1111-4111-8111-111111111111"))
	claim(support, old, false) // A claim may cite an older authored body.
	winner := claim(engineering, old, false)
	// A database upgraded through migration 288 can hold two claims of one group
	// and profile. Only one has the slot, so free it to seed the other.
	exec(`DELETE FROM mdm_layer_group_claims WHERE assignment_id=$1`, winner)
	claim(engineering, current, false) // Persisted duplicate intent must list the name once.
	claim(group("Retracted", uuid.New()), current, true)
	claim(group("Unrelated", uuid.New()), other, false)
	// One enrolment belongs to both groups and is covered by All devices.
	// Another is in a group's old revision only; its old delivery must not
	// stand in for current acknowledgement of its remaining standing intent.
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,removed_revision,enrolment_id) VALUES($1,2,DEFAULT,$3),($2,2,DEFAULT,$3),($1,1,2,$4)`, engineering, support, fleetReader.enrolment, groupReader.enrolment)
	standingClaim := func(profile uuid.UUID, platform any) {
		id := uuid.New()
		exec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,selector_platform,display_name,current_revision,created_by_user_id,created_at)
VALUES($1,'profile','all-devices',$2,'Standing assignment',1,$3,now())`, id, platform, actor)
		exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,1,'claim',$2,$3,$4,sha256(uuid_send($1)),sha256(''::bytea),now())`, id, profile, actor, session)
	}
	standingClaim(old, "macos")
	standingClaim(other, nil)
	standingClaim(mixed, nil)
	for _, target := range []uuid.UUID{fleetReader.enrolment, groupReader.enrolment} {
		evaluation, delivery := uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,generation,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at)
VALUES($1,$2,1,'selected','live','fixture',1,0,'[]','[]','{}',now())`, evaluation, target)
		exec(`INSERT INTO mdm_layer_device_state(enrolment_id,accepted_generation,accepted_evaluation_id,latest_evaluation_id,latest_sequence,dirty_seq,evaluated_seq)
VALUES($1,1,$2,$2,1,1,1)`, target, evaluation)
		exec(`INSERT INTO mdm_layer_generation_entries(enrolment_id,generation,canonical_key,desired,value,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,selector_revision,group_priority,group_priority_revision,targeting,compile_unit)
SELECT $1,1,key,'present','{}'::jsonb,$2,1,'profile','group',$3::uuid::text,2,1,1,'live','fixture-unit' FROM (VALUES ('key.one'),('key.two')) AS keys(key)`, target, winner, engineering)
		exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner,layer_generation)
VALUES($1,$2,'com.example.compiled',$3,$3,true,'imperative','imperative','imperative_below_product_floor',sha256(''::bytea),1,'effective','layer',1)`, delivery, target, old)
		exec(`INSERT INTO mdm_layer_units(enrolment_id,compile_unit,profile_assignment_id,last_changed_generation,authority_generation,contributors_digest,profile_id)
VALUES($1,'fixture-unit',$2,1,1,sha256(''::bytea),$3)`, target, delivery, old)
	}
	deviceClaim := uuid.New()
	exec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at)
VALUES($1,'profile','device',$2,'Device claim',1,$3,now())`, deviceClaim, auditor.enrolment, actor)
	exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,1,'claim',$2,$3,$4,sha256(uuid_send($1)),sha256(''::bytea),now())`, deviceClaim, old, actor, session)
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,'com.example.wifi',$3,true,'declarative','declarative_eligible',sha256(''::bytea),1,'failed')`, uuid.New(), auditor.enrolment, current)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	read := builderReadServerHTTP(t, pool)
	status, body := read(auditor, mdmBuilderLibraryPath, nil)
	var projection libraryRead
	if status != http.StatusOK || json.Unmarshal([]byte(body), &projection) != nil {
		t.Fatalf("status=%d body=%.300s", status, body)
	}
	wantTargets := targetsRead{Total: 3, OK: 1, Warn: 1, Fail: 1}
	found := map[string]bool{}
	for _, item := range projection.Items {
		found[item.ID] = true
		switch item.ID {
		case current.String():
			if item.LayerAssignments == nil || item.LayerAssignments.Groups != 3 || item.LayerAssignments.Devices != 1 ||
				!slices.Equal(item.LayerAssignments.GroupNames, []string{"Engineering", "Support"}) ||
				!slices.Equal(item.LayerAssignments.GroupIDs, []string{engineering.String(), support.String()}) ||
				!slices.Equal(item.StandingPlatforms, []string{"macos"}) ||
				item.Targets != wantTargets || item.Worst != builderread.StatusFail {
				t.Fatalf("assigned profile = %+v", item)
			}
		case mixed.String():
			if !slices.Equal(item.StandingPlatforms, []string{"supported"}) || item.Targets != (targetsRead{Total: 3, Warn: 3}) {
				t.Fatalf("Mac-only payload admitted iPhone or iPad targets to the standing audience: %+v", item)
			}
		case other.String():
			if item.Targets != (targetsRead{Total: 5, Warn: 5}) {
				t.Fatalf("dual-platform standing audience should include both the iPhone and iPad: %+v", item)
			}
		case idle.String():
			if item.LayerAssignments == nil || item.LayerAssignments.Groups != 0 || item.LayerAssignments.GroupNames == nil || len(item.LayerAssignments.GroupNames) != 0 {
				t.Fatalf("idle profile = %+v", item)
			}
		}
	}
	if !found[current.String()] || !found[idle.String()] || !found[mixed.String()] || !found[other.String()] || found[old.String()] {
		t.Fatalf("unexpected profile heads: %v", found)
	}

	status, body = read(auditor, mdmBuilderLibraryPath, func(request *http.Request) {
		request.URL.RawQuery = "configurationId=" + current.String()
	})
	var detail libraryRead
	if status != http.StatusOK || json.Unmarshal([]byte(body), &detail) != nil || len(detail.Items) != 1 || detail.Items[0].Targets != wantTargets {
		t.Fatalf("exact profile read: status=%d, detail=%+v", status, detail)
	}

	status, body = read(fleetReader, mdmBuilderLibraryPath, nil)
	var restricted struct {
		Items []struct {
			ID               string      `json:"id"`
			Targets          targetsRead `json:"targets"`
			Worst            string      `json:"worst"`
			LayerAssignments struct {
				Groups     int64           `json:"groups"`
				Devices    int64           `json:"devices"`
				GroupNames json.RawMessage `json:"groupNames"`
			} `json:"layerAssignments"`
		} `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &restricted) != nil || len(restricted.Items) != len(projection.Items) {
		t.Fatalf("fleet-only reader: status=%d, items=%d", status, len(restricted.Items))
	}
	for i, item := range restricted.Items {
		open := projection.Items[i]
		if item.ID != open.ID || item.Targets != open.Targets || item.Worst != open.Worst ||
			item.LayerAssignments.Groups != open.LayerAssignments.Groups || item.LayerAssignments.Devices != open.LayerAssignments.Devices {
			t.Fatal("fleet-only reader lost existing counts or status")
		}
		if string(item.LayerAssignments.GroupNames) != "null" {
			t.Fatal("fleet-only reader did not receive the required null groupNames")
		}
	}
	for _, name := range []string{"Engineering", "Support", "Retracted", "Unrelated", engineering.String(), support.String()} {
		if strings.Contains(body, name) {
			t.Fatal("fleet-only response contains a group name")
		}
	}
	if status, body := read(groupReader, mdmBuilderLibraryPath, nil); status != http.StatusForbidden || strings.Contains(body, `"items"`) {
		t.Fatalf("group-only reader: status=%d, want 403 without items", status)
	}

	t.Run("delivery counts cover direct overlap, partial failure and withdrawal", func(t *testing.T) {
		partialMac := seedProfileScopeEnrolment(ctx, t, pool, "delivery-partial")
		withdrawMac := seedProfileScopeEnrolment(ctx, t, pool, "delivery-withdraw")
		tx, err := h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := tx.Exec(ctx, query, args...); err != nil {
				t.Fatal(err)
			}
		}
		deliveryProfile := uuid.New()
		exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
VALUES($1,'com.example.delivery',$2,'delivery',sha256('delivery'::bytea),ARRAY['com.apple.wifi.managed'],'raw_upload')`, deliveryProfile, uuid.New())
		partialGroup := uuid.New()
		exec(`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Delivery Partial',2,$2,now(),now())`, partialGroup, actor)
		exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
VALUES($1,1,'Delivery Partial',sha256(''::bytea),$2,now(),NULL),($1,2,'Delivery Partial',sha256(''::bytea),$2,now(),1)`, partialGroup, actor)
		exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,2,$2)`, partialGroup, partialMac)
		partialClaim := uuid.New()
		exec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
VALUES($1,'profile','group',$2,'Partial group claim',1,$3,now())`, partialClaim, partialGroup, actor)
		exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,1,'claim',$2,$3,$4,sha256(uuid_send($1)),sha256(''::bytea),now())`, partialClaim, deliveryProfile, actor, session)
		// Two compile units for the same claim on one Mac: one effective, one failed.
		evaluation, unitOK, unitFail := uuid.New(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,generation,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at)
VALUES($1,$2,1,'selected','live','fixture',1,0,'[]','[]','{}',now())`, evaluation, partialMac)
		exec(`INSERT INTO mdm_layer_device_state(enrolment_id,accepted_generation,accepted_evaluation_id,latest_evaluation_id,latest_sequence,dirty_seq,evaluated_seq)
VALUES($1,1,$2,$2,1,1,1)`, partialMac, evaluation)
		exec(`INSERT INTO mdm_layer_generation_entries(enrolment_id,generation,canonical_key,desired,value,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,selector_revision,group_priority,group_priority_revision,targeting,compile_unit)
VALUES($1,1,'delivery.ok','present','{}'::jsonb,$2,1,'profile','group',$3::uuid::text,2,1,1,'live','unit-ok'),
      ($1,1,'delivery.fail','present','{}'::jsonb,$2,1,'profile','group',$3::uuid::text,2,1,1,'live','unit-fail')`, partialMac, partialClaim, partialGroup)
		exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner,layer_generation)
VALUES($1,$3,'com.example.delivery.ok',$4,$4,true,'imperative','imperative','imperative_below_product_floor',sha256(''::bytea),1,'effective','layer',1),
      ($2,$3,'com.example.delivery.fail',$4,NULL,true,'imperative',NULL,'imperative_below_product_floor',sha256(''::bytea),1,'failed','layer',1)`, unitOK, unitFail, partialMac, deliveryProfile)
		exec(`INSERT INTO mdm_layer_units(enrolment_id,compile_unit,profile_assignment_id,last_changed_generation,authority_generation,contributors_digest,profile_id)
VALUES($1,'unit-ok',$2,1,1,sha256(''::bytea),$4),($1,'unit-fail',$3,1,1,sha256(''::bytea),$4)`, partialMac, unitOK, unitFail, deliveryProfile)
		// Same Mac holds both a direct effective assignment and an unevaluated layered claim.
		directLayerClaim := uuid.New()
		exec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at)
VALUES($1,'profile','device',$2,'Direct overlap claim',1,$3,now())`, directLayerClaim, auditor.enrolment, actor)
		exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,1,'claim',$2,$3,$4,sha256(uuid_send($1)),sha256(''::bytea),now())`, directLayerClaim, deliveryProfile, actor, session)
		exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,'com.example.delivery',$3,$3,true,'imperative','imperative','imperative_below_product_floor',sha256(''::bytea),1,'effective'),
      ($4,$5,'com.example.delivery',NULL,NULL,false,'imperative',NULL,'imperative_below_product_floor',sha256(''::bytea),1,'imperative_remove_pending')`, uuid.New(), auditor.enrolment, deliveryProfile, uuid.New(), withdrawMac)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}

		want := targetsRead{Total: 2, OK: 1, Warn: 0, Fail: 1, Withdrawing: 1}
		query := func(r *http.Request) { r.URL.RawQuery = "configurationId=" + deliveryProfile.String() }
		status, body := read(auditor, mdmBuilderLibraryPath, query)
		var full libraryRead
		if status != http.StatusOK || json.Unmarshal([]byte(body), &full) != nil || len(full.Items) != 1 {
			t.Fatalf("full delivery read: status=%d body=%s", status, body)
		}
		got := full.Items[0]
		if got.Targets != want || got.Worst != builderread.StatusFail || got.LayerAssignments == nil ||
			got.LayerAssignments.Groups != 1 || got.LayerAssignments.Devices != 1 ||
			!slices.Equal(got.LayerAssignments.GroupNames, []string{"Delivery Partial"}) ||
			!slices.Equal(got.LayerAssignments.GroupIDs, []string{partialGroup.String()}) {
			t.Fatalf("full delivery item = %+v", got)
		}
		status, body = read(fleetReader, mdmBuilderLibraryPath, query)
		var restrictedDelivery struct {
			Items []struct {
				ID               string      `json:"id"`
				Targets          targetsRead `json:"targets"`
				Worst            string      `json:"worst"`
				LayerAssignments struct {
					Groups     int64           `json:"groups"`
					Devices    int64           `json:"devices"`
					GroupNames json.RawMessage `json:"groupNames"`
					GroupIDs   json.RawMessage `json:"groupIds"`
				} `json:"layerAssignments"`
			} `json:"items"`
		}
		if status != http.StatusOK || json.Unmarshal([]byte(body), &restrictedDelivery) != nil || len(restrictedDelivery.Items) != 1 {
			t.Fatalf("restricted delivery read: status=%d body=%s", status, body)
		}
		r := restrictedDelivery.Items[0]
		if r.ID != deliveryProfile.String() || r.Targets != want || r.Worst != builderread.StatusFail ||
			r.LayerAssignments.Groups != 1 || r.LayerAssignments.Devices != 1 ||
			string(r.LayerAssignments.GroupNames) != "null" || len(r.LayerAssignments.GroupIDs) != 0 ||
			strings.Contains(body, "Delivery Partial") || strings.Contains(body, partialGroup.String()) {
			t.Fatalf("restricted delivery item = %+v body=%s", r, body)
		}
	})
}

// Each family is truncated AFTER ordering by worst state: a FAIL that sorts
// last by identifier must survive a full page of healthy rows.
func TestMDMBuilderLibraryKeepsFailuresWhenPartial(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	auditor := seedDeclarationsReader(ctx, t, h, 0, "auditor")
	read := builderReadServerHTTP(t, pool)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
    SELECT gen_random_uuid(),'com.example.bulk.'||lpad(n::text,4,'0'),gen_random_uuid(),convert_to('body'||n,'UTF8'),sha256(convert_to('body'||n,'UTF8')),ARRAY['com.apple.wifi.managed'],'raw_upload'
    FROM generate_series(1,$1) AS n`, builderread.MaximumLibraryItems+5); err != nil {
		t.Fatal(err)
	}
	failing := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'zz.example.failing',$2,'\x01','\x`+strings.Repeat("ee", 32)+`',ARRAY['com.apple.wifi.managed'],'raw_upload')`, failing, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'zz.example.failing',$3,true,'declarative','declarative_eligible',$4,1,'failed')`, uuid.New(), auditor.enrolment, failing, bytes.Repeat([]byte{6}, 32)); err != nil {
		t.Fatal(err)
	}
	status, body := read(auditor, mdmBuilderLibraryPath, nil)
	var library libraryRead
	if status != 200 || json.Unmarshal([]byte(body), &library) != nil {
		t.Fatalf("status=%d body=%.300s", status, body)
	}
	if library.Status != "partial" || len(library.Items) != builderread.MaximumLibraryItems || library.Items[0].Identifier != "zz.example.failing" || library.Items[0].Worst != builderread.StatusFail {
		t.Fatalf("partial library kept %d items, first %+v", len(library.Items), library.Items[0])
	}
}
