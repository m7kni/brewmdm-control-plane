package adeprofile_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

type backupReview struct {
	Status          string `json:"status"`
	AssignmentCount int    `json:"assignmentCount"`
	Digest          string `json:"planDigest"`
}

func backupBody(t *testing.T, mode, resource, digest string) string {
	t.Helper()
	body := map[string]string{"mode": mode, "resource": resource}
	if digest != "" {
		body["expectedPlanDigest"] = digest
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func fixtureADEBackup(t *testing.T, retired *bool, selection ...string) string {
	t.Helper()
	const server, profile = "fixture-source", "SOURCE-DEFINITION"
	hash := sha256.Sum256([]byte(server + ":" + profile))
	spec := map[string]any{
		"name": "Retained Macs", "serverId": server, "profileUuid": profile, "platform": "macos",
		"osMajor": 27, "osMinor": 0, "isMandatory": true, "isSupervised": true, "isMdmRemovable": false,
		"awaitDeviceConfigured": true, "skipSetupItems": []string{"Siri"},
		"autoAdvanceSetup": true, "language": "jpn", "region": "JP",
	}
	if retired != nil {
		spec["retired"] = *retired
	}
	if len(selection) > 0 {
		spec["assignedDeviceIds"] = selection
	}
	encoded, err := json.Marshal(map[string]any{
		"apiVersion": fleetconfig.APIVersion, "kind": "ADEProfile", "key": "imported-adeprofile-" + hex.EncodeToString(hash[:]),
		"desiredState": "present", "spec": spec,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestADEBackupRequiresExplicitDefinitionsOnlyAndPreservesDestination(t *testing.T) {
	t.Parallel()
	const coincident = "FIXTURE-COMMON-SERIAL"
	const untouched = "FIXTURE-UNAFFECTED"
	c := newConsole(t, coincident, untouched)
	c.apple.devices[untouched] = "FIXTURE-UNCHANGED-PROFILE"
	c.saveContact("organisation.supportEmail", json.RawMessage(`"restore-help@example.test"`), 0)
	id := uuid.New()
	path := "/api/v1/mdm/ade-profiles/restore/" + id.String()
	active := false
	selected := aderead.RecordID(coincident)
	other := aderead.RecordID("FIXTURE-SOURCE-ONLY")
	resource := fixtureADEBackup(t, &active, selected, other)
	reviewBody := backupBody(t, "plan", resource, "")
	review := decode[backupReview](c, c.request(ownerSession, http.MethodPost, path, reviewBody), http.StatusOK)
	if review.Status != "assignment-restore-blocked" || review.AssignmentCount != 2 || review.Digest == "" {
		t.Fatalf("wrong review: %+v", review)
	}
	for actor, want := range map[byte]int{0: http.StatusUnauthorized, operatorSession: http.StatusForbidden} {
		if got := c.request(actor, http.MethodPost, path, reviewBody).Code; got != want {
			t.Fatalf("review authority = %d, want %d", got, want)
		}
	}
	reordered := fixtureADEBackup(t, &active, other, selected)
	if same := decode[backupReview](c, c.request(ownerSession, http.MethodPost, path, backupBody(t, "plan", reordered, "")), http.StatusOK); same.Digest != review.Digest {
		t.Fatal("ordering changed the identity of the exact selection")
	}
	changed := fixtureADEBackup(t, &active, selected, aderead.RecordID("FIXTURE-OTHER-SOURCE"))
	changedReview := decode[backupReview](c, c.request(ownerSession, http.MethodPost, path, backupBody(t, "plan", changed, "")), http.StatusOK)
	if changedReview.Digest == review.Digest {
		t.Fatal("different source selection produced the same review")
	}
	for _, tc := range []struct {
		body string
		want int
	}{
		{backupBody(t, "assignments", resource, review.Digest), http.StatusBadRequest},
		{backupBody(t, "definitions-only", resource, ""), http.StatusBadRequest},
		{backupBody(t, "definitions-only", changed, review.Digest), http.StatusConflict},
		{backupBody(t, "plan", fixtureADEBackup(t, &active, selected, selected), ""), http.StatusBadRequest},
		{backupBody(t, "plan", strings.Replace(resource, `"region":"JP"`, `"region":"JP","region":"GB"`, 1), ""), http.StatusBadRequest},
	} {
		if got := c.request(ownerSession, http.MethodPost, path, tc.body).Code; got != tc.want {
			t.Fatalf("unsafe restore request = %d, want %d", got, tc.want)
		}
	}
	retired := true
	for state, status := range map[*bool]string{&retired: "retired", nil: "retirement-unknown"} {
		candidate := fixtureADEBackup(t, state)
		plan := decode[backupReview](c, c.request(ownerSession, http.MethodPost, path, backupBody(t, "plan", candidate, "")), http.StatusOK)
		if plan.Status != status || c.request(ownerSession, http.MethodPost, path, backupBody(t, "definitions-only", candidate, plan.Digest)).Code != http.StatusConflict {
			t.Fatalf("definition with %s was not blocked", status)
		}
	}
	if len(c.list().Changes) != 0 || len(c.apple.defined) != 0 || c.apple.assignments != 0 {
		t.Fatal("a preview or refusal recorded a change")
	}
	apply := backupBody(t, "definitions-only", resource, review.Digest)
	// A different local account must not accept the already reviewed request.
	c.seed(`UPDATE mdm_instance_credentials SET server_uuid=$1 WHERE credential_kind='ade-token'`, "fixture-rebound")
	if got := c.request(ownerSession, http.MethodPost, path, apply).Code; got != http.StatusConflict {
		t.Fatalf("review survived an account change: HTTP %d", got)
	}
	c.seed(`UPDATE mdm_instance_credentials SET server_uuid=$1 WHERE credential_kind='ade-token'`, fixtureServer)
	pending := decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, path, apply), http.StatusAccepted)
	if pending.ID != id.String() || pending.Outcome != "pending" || pending.DeviceCount != 0 || len(c.apple.defined) != 0 {
		t.Fatal("definitions-only did not queue exactly one definition without a provider call")
	}
	c.run(true)
	change := c.change(id)
	if change.Outcome != "completed" || len(change.Devices) != 0 || len(c.apple.defined) != 1 || c.apple.assignments != 0 || c.apple.devices[coincident] != "" || c.apple.devices[untouched] != "FIXTURE-UNCHANGED-PROFILE" {
		t.Fatal("definition restore changed a device assignment or lost readback")
	}
	var actor uuid.UUID
	if err := c.h.ApplicationPool().QueryRow(t.Context(), `SELECT requested_by_user_id FROM mdm_ade_profile_changes WHERE id=$1`, id).Scan(&actor); err != nil || actor != c.owner {
		t.Fatalf("restore did not retain the requesting browser actor: %v", err)
	}
	wire := c.apple.defined[0]
	if wire["url"] != deviceOrigin+"/mdm/v1/ade/enroll" || wire["auto_advance_setup"] != true || wire["language"] != "jpn" || wire["region"] != "JP" || wire["support_email_address"] != nil || wire["profile_uuid"] != nil {
		t.Fatal("definition restore lost Setup Assistant fields or applied source authority or destination defaults")
	}
	if got := decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, path, apply), http.StatusAccepted); got.ID != pending.ID || got.Outcome != "completed" {
		t.Fatal("exact replay did not return the recorded result")
	}
	if got := c.request(ownerSession, http.MethodPost, path, backupBody(t, "definitions-only", changed, changedReview.Digest)).Code; got != http.StatusConflict {
		t.Fatalf("changed reviewed selection reused the original change ID: %d", got)
	}
	c.run(false)
}

func TestADEBackupObservedAssignmentsRoundTrip(t *testing.T) {
	t.Parallel()
	const sourceSelection = "FIXTURE-BACKUP-SOURCE"
	const destinationSelection = "FIXTURE-BACKUP-DESTINATION"
	const formerSelection = "FIXTURE-BACKUP-FORMER"
	const reference = "fixture-business@fixture-slot"
	source := newConsole(t, sourceSelection, formerSelection, "FIXTURE-BACKUP-UNASSIGNED")
	source.saveContact(runtimesettings.AppleBusinessBinding.Key(), json.RawMessage(`"`+reference+`"`), 0)
	source.define()
	profile := source.list().Profiles[0]
	assignPath := func(id string) string { return "/api/v1/mdm/ade-profiles/" + id + "/assignments" }
	decode[adeprofile.Change](source, source.request(ownerSession, http.MethodPost, assignPath(profile.ID), assignment(uuid.New(), sourceSelection, formerSelection)), http.StatusAccepted)
	source.run(true)
	// A subsequent provider reassignment must win over the old receipt.
	source.apple.devices[formerSelection] = "FIXTURE-OTHER-PROFILE"
	lifecycle, closeCredential, err := source.connect(t.Context(), fixtureServer, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeCredential()
	if _, err = lifecycle.SyncWithSummary(t.Context()); err != nil {
		t.Fatal(err)
	}
	if observed := source.list().Profiles[0].ObservedDevices; observed != 1 {
		t.Fatalf("source did not observe the assignment: %d", observed)
	}
	export := func(c *console, selected string) (string, string) {
		t.Helper()
		service, err := fleetconfig.NewService(c.h.ApplicationPool(), fleetconfig.Limits{MaximumTargets: 1})
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := service.Export(t.Context(), fleetconfig.ExportRequest{Scope: fleetconfig.Scope{Mode: "partial", Kinds: []string{"ADEProfile", "AppleBusinessBinding"}}, SourceRevision: strings.Repeat("a", 40)})
		if err != nil || len(bundle.Files) != 2 {
			t.Fatalf("export: files=%d err=%v", len(bundle.Files), err)
		}
		var definition, binding string
		for _, file := range append([]fleetconfig.TransportFile{bundle.Root}, bundle.Files...) {
			raw, err := base64.StdEncoding.DecodeString(file.ContentBase64)
			if err != nil {
				t.Fatal(err)
			}
			for _, blocked := range []string{fixtureVersion, deviceOrigin, `"url"`, `"access_token"`, `"cursor"`, "constructed-", `"serial_number"`, `"model"`} {
				if bytes.Contains(raw, []byte(blocked)) {
					t.Fatal("export included non-portable authority or runtime data")
				}
			}
			if file.Path == bundle.Root.Path {
				continue
			}
			var resource fleetconfig.Resource
			if err = json.Unmarshal(raw, &resource); err != nil {
				t.Fatal(err)
			}
			switch resource.Kind {
			case "ADEProfile":
				var spec struct {
					AssignedDeviceIDs []string `json:"assignedDeviceIds"`
				}
				if json.Unmarshal(resource.Spec, &spec) != nil || !slices.Equal(spec.AssignedDeviceIDs, []string{aderead.RecordID(selected)}) {
					t.Fatal("export did not retain exactly the observed source selection")
				}
				definition = string(raw)
			case "AppleBusinessBinding":
				var spec map[string]string
				if json.Unmarshal(resource.Spec, &spec) != nil || len(spec) != 3 || spec["name"] != "Apple Business" {
					t.Fatal("export contained more than the Apple Business reference")
				}
				binding = spec["serviceId"] + "@" + spec["credentialVersion"]
			}
		}
		if definition == "" || binding != reference {
			t.Fatal("export omitted the definition or exact binding reference")
		}
		return definition, binding
	}
	resource, binding := export(source, sourceSelection)
	dst := newConsole(t, sourceSelection, destinationSelection)
	path := "/api/v1/mdm/ade-profiles/restore/" + uuid.NewString()
	calls := dst.apple.calls
	review := decode[backupReview](dst, dst.request(ownerSession, http.MethodPost, path, backupBody(t, "plan", resource, "")), http.StatusOK)
	if review.Status != "assignment-restore-blocked" || review.AssignmentCount != 1 || review.Digest == "" {
		t.Fatal("dry review did not report the unresolved destination selection")
	}
	if w := dst.request(ownerSession, http.MethodPost, path, backupBody(t, "definitions-only", resource, strings.Repeat("0", 64))); w.Code != http.StatusConflict {
		t.Fatalf("stale review was not refused: HTTP %d", w.Code)
	}
	if len(dst.list().Profiles) != 0 || len(dst.list().Changes) != 0 || dst.apple.calls != calls {
		t.Fatal("dry review or refusal wrote destination state")
	}
	decode[adeprofile.Change](dst, dst.request(ownerSession, http.MethodPost, path, backupBody(t, "definitions-only", resource, review.Digest)), http.StatusAccepted)
	dst.run(true)
	if dst.apple.assignments != 0 || dst.apple.devices[sourceSelection] != "" {
		t.Fatal("definition import treated a coincident source reference as a destination")
	}
	imported := dst.list().Profiles[0]
	if imported.ProfileName != profile.ProfileName || !slices.Equal(slices.Sorted(slices.Values(imported.SkipSetupItems)), slices.Sorted(slices.Values(profile.SkipSetupItems))) || imported.ObservedDevices != 0 {
		t.Fatal("definition did not round-trip without assignments")
	}
	// The normal assignment writer can be used after an operator picks a device
	// on the destination. No source reference is input to that writer.
	decode[adeprofile.Change](dst, dst.request(ownerSession, http.MethodPost, assignPath(imported.ID), assignment(uuid.New(), destinationSelection)), http.StatusAccepted)
	dst.run(true)
	if dst.apple.assignments != 1 || dst.apple.devices[sourceSelection] != "" || dst.apple.devices[destinationSelection] != imported.ProfileUUID {
		t.Fatal("manual destination assignment did not affect only the newly selected device")
	}
	settings := runtimesettings.NewStore(dst.h.ApplicationPool(), runtimesettings.Shipped)
	if value, err := runtimesettings.AppleBusinessBinding.Get(t.Context(), settings); err != nil || value != "" {
		t.Fatal("ADE restore changed the unrelated Apple Business binding")
	}
	value, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	// Rebind the setting through its authenticated writer. This fixture never
	// provisions a custody file or starts the Apple Business runtime.
	dst.saveContact(runtimesettings.AppleBusinessBinding.Key(), value, 0)
	export(dst, destinationSelection)
}

func TestADEBackupRoundTripsSignInWithoutSourceOrigin(t *testing.T) {
	t.Parallel()
	source := newConsole(t)
	options := map[string]any{"requireSignIn": true, "prefillPrimaryAccount": true, "lockPrimaryAccount": true}
	decode[adeprofile.Change](source, source.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), options)), http.StatusAccepted)
	source.run(true)
	service, err := fleetconfig.NewService(source.h.ApplicationPool(), fleetconfig.Limits{MaximumTargets: 1})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := service.Export(t.Context(), fleetconfig.ExportRequest{Scope: fleetconfig.Scope{Mode: "partial", Kinds: []string{"ADEProfile"}}, SourceRevision: strings.Repeat("a", 40)})
	if err != nil || len(bundle.Files) != 1 {
		t.Fatalf("sign-in profile export: files=%d err=%v", len(bundle.Files), err)
	}
	raw, err := base64.StdEncoding.DecodeString(bundle.Files[0].ContentBase64)
	if err != nil {
		t.Fatal(err)
	}
	for _, blocked := range []string{deviceOrigin, `"url"`, `"configuration_web_url"`, `"configurationWebUrl"`} {
		if bytes.Contains(raw, []byte(blocked)) {
			t.Fatal("export included a source enrolment URL")
		}
	}
	var resource struct{ Spec map[string]any }
	if json.Unmarshal(raw, &resource) != nil || resource.Spec["requireSignIn"] != true || resource.Spec["prefillPrimaryAccount"] != true || resource.Spec["lockPrimaryAccount"] != true {
		t.Fatal("export did not retain sign-in and primary-account choices")
	}
	const destinationOrigin = "https://destination.example.test"
	dst := syncConsole(t, newUnsyncedConsoleAtOrigin(t, nil, destinationOrigin))
	path := "/api/v1/mdm/ade-profiles/restore/" + uuid.NewString()
	calls := dst.apple.calls
	var importedResource map[string]any
	if err := json.Unmarshal(raw, &importedResource); err != nil {
		t.Fatal(err)
	}
	importedResource["spec"] = resource.Spec
	for _, field := range []string{"url", "configuration_web_url", "configurationWebUrl"} {
		resource.Spec[field] = "https://untrusted.example.test/mdm/v1/ade/auth"
		tampered, err := json.Marshal(importedResource)
		if err != nil {
			t.Fatal(err)
		}
		if dst.request(ownerSession, http.MethodPost, path, backupBody(t, "plan", string(tampered), "")).Code != http.StatusBadRequest {
			t.Fatalf("expected restore to reject a supplied %s", field)
		}
		delete(resource.Spec, field)
	}
	plan := decode[backupReview](dst, dst.request(ownerSession, http.MethodPost, path, backupBody(t, "plan", string(raw), "")), http.StatusOK)
	if plan.Status != "definition-ready" || dst.apple.calls != calls || len(dst.list().Changes) != 0 {
		t.Fatal("planning a sign-in restore did provider work or queued a change")
	}
	decode[adeprofile.Change](dst, dst.request(ownerSession, http.MethodPost, path, backupBody(t, "definitions-only", string(raw), plan.Digest)), http.StatusAccepted)
	dst.run(true)
	if len(dst.apple.defined) != 1 || dst.apple.defined[0]["configuration_web_url"] != destinationOrigin+"/mdm/v1/ade/auth" || dst.apple.defined[0]["url"] != destinationOrigin+"/mdm/v1/ade/enroll" || dst.apple.assignments != 0 {
		t.Fatal("restored definition did not use only the destination URLs")
	}
	profiles := dst.list().Profiles
	if len(profiles) != 1 || !profiles[0].RequireSignIn || !profiles[0].PrefillPrimaryAccount || !profiles[0].LockPrimaryAccount {
		t.Fatal("restored profile lost its sign-in or primary-account choices")
	}
}

func TestADEBackupExportsLifecycleFieldsWithoutAuthority(t *testing.T) {
	t.Parallel()
	c := newConsole(t)
	id := uuid.New()
	input := map[string]any{"autoAdvanceSetup": false, "language": "jpn", "region": "JP", "skipSetupItems": []string{"Siri"}, "supportEmailAddress": nil, "supportPhoneNumber": nil}
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(id, input)), http.StatusAccepted)
	c.run(true)
	service, err := fleetconfig.NewService(c.h.ApplicationPool(), fleetconfig.Limits{MaximumTargets: 1})
	if err != nil {
		t.Fatal(err)
	}
	export := func(wantRetired bool) string {
		t.Helper()
		bundle, err := service.Export(t.Context(), fleetconfig.ExportRequest{Scope: fleetconfig.Scope{Mode: "partial", Kinds: []string{"ADEProfile"}}, SourceRevision: strings.Repeat("a", 40)})
		if err != nil || len(bundle.Files) != 1 {
			t.Fatalf("export versioned ADE definition: files=%d err=%v", len(bundle.Files), err)
		}
		var raw []byte
		for _, file := range append([]fleetconfig.TransportFile{bundle.Root}, bundle.Files...) {
			raw, err = base64.StdEncoding.DecodeString(file.ContentBase64)
			if err != nil {
				t.Fatal(err)
			}
			for _, blocked := range []string{fixtureVersion, deviceOrigin, `"url"`, `"assignedDeviceIds"`, `"access_token"`, `"cursor"`} {
				if bytes.Contains(raw, []byte(blocked)) {
					t.Fatal("definition export included non-portable authority or runtime data")
				}
			}
		}
		var resource struct{ Spec map[string]json.RawMessage }
		if json.Unmarshal(raw, &resource) != nil {
			t.Fatal("decode exported resource")
		}
		retirement, _ := json.Marshal(wantRetired)
		for key, want := range map[string]string{"retired": string(retirement), "autoAdvanceSetup": "false", "language": `"jpn"`, "region": `"JP"`, "skipSetupItems": `["Siri"]`} {
			if got := string(resource.Spec[key]); got != want {
				t.Fatalf("export %s = %s, want %s", key, got, want)
			}
		}
		return string(raw)
	}
	active := export(false)
	profile := c.list().Profiles[0]
	if w := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles/"+profile.ID+"/retirement", `{}`); w.Code != http.StatusNoContent {
		t.Fatalf("retiring exported profile: HTTP %d", w.Code)
	}
	retired := export(true)
	dst := newConsole(t)
	restore := "/api/v1/mdm/ade-profiles/restore/" + uuid.NewString()
	history := decode[backupReview](dst, dst.request(ownerSession, http.MethodPost, restore, backupBody(t, "plan", retired, "")), http.StatusOK)
	if history.Status != "retired" || dst.request(ownerSession, http.MethodPost, restore, backupBody(t, "definitions-only", retired, history.Digest)).Code != http.StatusConflict {
		t.Fatal("retired history was made restorable")
	}
	plan := decode[backupReview](dst, dst.request(ownerSession, http.MethodPost, restore, backupBody(t, "plan", active, "")), http.StatusOK)
	decode[adeprofile.Change](dst, dst.request(ownerSession, http.MethodPost, restore, backupBody(t, "definitions-only", active, plan.Digest)), http.StatusAccepted)
	dst.run(true)
	wire := dst.apple.defined[0]
	if wire["auto_advance_setup"] != false || wire["language"] != "jpn" || wire["region"] != "JP" || dst.apple.assignments != 0 {
		t.Fatal("active definition didn't round-trip its exact Setup Assistant fields without assignments")
	}
}
