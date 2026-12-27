package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/micromdm/plist"
)

func TestGroupProfileImportLayerRouteFollowsMembership(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	admin := layerHTTPPrincipal(t, h, "admin", false)
	importer := layerHTTPPrincipal(t, h, "admin", false)
	// These are the synthetic cookies sent by layerHTTPWrite.
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	if _, err := pool.Exec(ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, importer.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	enrolment, channel := layerHTTPEnrolment(t, h)
	secondEnrolment, secondChannel := layerHTTPEnrolment(t, h)
	endpoint, secondEndpoint := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Late member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Steady member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, secondEndpoint, admin.UserID); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("group profile import correlation"))
	for _, pair := range []struct {
		channel  string
		endpoint uuid.UUID
	}{{channel, endpoint}, {secondChannel, secondEndpoint}} {
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), pair.channel, pair.endpoint, digest[:]); err != nil {
			t.Fatal(err)
		}
	}

	groupService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	groupKey := sha256.Sum256([]byte("create group"))
	groupRequest := sha256.Sum256([]byte("create empty group request"))
	group, err := groupService.Create(ctx, groups.CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: "Import test group", IdempotencyDigest: groupKey[:], RequestFingerprint: groupRequest[:]})
	if err != nil {
		t.Fatal(err)
	}
	groupID := group.Group.ID

	const uploadBytes = 64 << 10
	validator, err := profiles.NewValidator(uploadBytes)
	if err != nil {
		t.Fatal(err)
	}
	authoring := layercompose.NewAuthoring(pool, validator, nil)
	correlation, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "group-import-test", Ready: mdmProfileOpenAPIReadiness{},
		MDMLayer: &httpapi.MDMLayerRoutesConfig{Sessions: auth.NewStore(pool), Authoring: authoring, Correlation: correlation,
			Control: layercompose.NewControlWriter(pool), ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: uploadBytes, PageItems: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	priority := layerHTTPWrite(t, router, http.MethodPut, "/api/v1/mdm/device-groups/"+groupID+"/layer-priority", `{"priority":20}`, "group-import-priority-key", true)
	if priority.Code != http.StatusOK {
		t.Fatalf("set existing group priority: %d %s", priority.Code, priority.Body)
	}

	const identifier = "com.example.group-import"
	profileUUID := uuid.NewString()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": profileUUID,
		"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1,
			"PayloadIdentifier": identifier + ".login", "PayloadUUID": uuid.NewString(), "LoginwindowText": "Managed endpoint"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Valid XML at the decoded upload limit; its base64 JSON is larger than
	// the ordinary browser request limit. Whitespace does not change the plist.
	raw = append(raw, bytes.Repeat([]byte(" "), uploadBytes-len(raw))...)
	requestBody := func(profile []byte) string {
		return fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"group","groupId":%q},"displayName":"Imported profile","claim":{"profile":{"rawBase64":%q}}}`,
			groupID, base64.StdEncoding.EncodeToString(profile))
	}
	const path = "/api/v1/mdm/layer-assignments"
	const key = "group-import-profile-key"
	upload := func(profile []byte, key string, wantStatus int) *bytes.Buffer {
		t.Helper()
		result := layerHTTPWrite(t, router, http.MethodPost, path, requestBody(profile), key, true)
		if result.Code != wantStatus {
			t.Fatalf("upload: got %d, want %d: %s", result.Code, wantStatus, result.Body)
		}
		return result.Body
	}
	var receipt layercompose.AssignmentRevision
	if err := json.Unmarshal(upload(raw, key, http.StatusCreated).Bytes(), &receipt); err != nil || receipt.AssignmentID == uuid.Nil || receipt.Revision != 1 || receipt.State != "evaluation_pending" {
		t.Fatalf("standing assignment receipt: %+v %v", receipt, err)
	}
	var replay layercompose.AssignmentRevision
	if err := json.Unmarshal(upload(raw, key, http.StatusCreated).Bytes(), &replay); err != nil || replay != receipt {
		t.Fatalf("replay: %+v %v", replay, err)
	}
	// A reload lists the standing assignment without any create in the session.
	listed := layerHTTPRead(t, router, path)
	var assignments layercompose.GroupAssignmentPage
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &assignments) != nil || len(assignments.Items) != 1 || assignments.NextCursor != nil ||
		assignments.Items[0].AssignmentID != receipt.AssignmentID || assignments.Items[0].GroupID.String() != groupID || assignments.Items[0].GroupName != "Import test group" || assignments.Items[0].CurrentRevision != 1 ||
		assignments.Items[0].Published || assignments.Items[0].ProfileID == nil {
		t.Fatalf("group assignment list: %d %s", listed.Code, listed.Body)
	}
	filterPath := path + "?assignmentId=" + receipt.AssignmentID.String()
	if filtered := layerHTTPRead(t, router, filterPath); filtered.Code != http.StatusOK || filtered.Body.String() != listed.Body.String() {
		t.Fatalf("filtered assignment list: %d %s", filtered.Code, filtered.Body)
	}
	if mixed := layerHTTPRead(t, router, filterPath+"&cursor="); mixed.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous assignment list query: %d %s", mixed.Code, mixed.Body)
	}
	if extra := layerHTTPRead(t, router, path+"?limit=500"); extra.Code != http.StatusBadRequest {
		t.Fatalf("unbounded assignment list query: %d %s", extra.Code, extra.Body)
	}
	// A new request with updated bytes but the same PayloadIdentifier must
	// leave the original assignment as the only claimant when a device joins.
	updated := bytes.Replace(raw, []byte("Managed endpoint"), []byte("Assigned device"), 1)
	upload(updated, "group-import-repeat-key", http.StatusConflict)
	// The extra decoded byte does not require another base64 quantum.
	upload(append(bytes.Clone(raw), ' '), "group-import-oversized-key", http.StatusBadRequest)

	delivery := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
	worker := layercompose.NewWorker(pool, delivery, nil)
	queue := mdmcommand.NewPostgresQueue(pool, delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
	tick := func() {
		t.Helper()
		if err := worker.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	poll := func(result mdmcommand.Result, want string) *mdmcommand.QueueCommand {
		t.Helper()
		response, err := queue.ReportAndNext(ctx, enrolment, result)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if response.Command != nil {
			got = response.Command.RequestType
		}
		if got != want {
			t.Fatalf("device poll: got %q, want %q", got, want)
		}
		return response.Command
	}
	changeMembership := func(change string, members []string, wantRevision uint64) {
		t.Helper()
		key := sha256.Sum256([]byte("membership key " + change))
		fingerprint := sha256.Sum256([]byte("membership request " + change))
		revised, err := groupService.Revise(ctx, groups.ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: groupID,
			Name: group.Group.Name, EndpointIDs: members, IdempotencyDigest: key[:], RequestFingerprint: fingerprint[:]})
		if err != nil || revised.Revision.Revision != wantRevision {
			t.Fatalf("membership %s: revision %d: %v", change, revised.Revision.Revision, err)
		}
	}
	ack := func(command *mdmcommand.QueueCommand, raw []byte, want string) *mdmcommand.QueueCommand {
		t.Helper()
		return poll(mdmcommand.Result{Status: "Acknowledged", CommandUUID: command.UUID, Raw: raw}, want)
	}
	witness := func(command *mdmcommand.QueueCommand, list []any, want string) {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{"ProfileList": list})
		if err != nil {
			t.Fatal(err)
		}
		ack(command, raw, "")
		var state string
		if err := pool.QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2 AND owner='layer'`, enrolment, identifier).Scan(&state); err != nil || state != want {
			t.Fatalf("observed profile: got %q, want %q: %v", state, want, err)
		}
	}
	idle := mdmcommand.Result{Status: "Idle"}
	acknowledgement := []byte(`<plist version="1.0"><dict/></plist>`)
	tick()
	poll(idle, "")
	if got := readAllMembers(t, router, receipt.AssignmentID); len(got) != 0 {
		t.Fatalf("members before anyone joined: %+v", got)
	}

	changeMembership("join", []string{endpoint.String(), secondEndpoint.String()}, 2)
	tick()
	install := poll(idle, "InstallProfile")
	var installed struct{ Command struct{ Payload []byte } }
	if err := plist.Unmarshal(install.Raw, &installed); err != nil || !bytes.Equal(installed.Command.Payload, raw) {
		t.Fatalf("install did not carry the imported bytes: %v", err)
	}
	witness(ack(install, acknowledgement, "ProfileList"), []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": profileUUID}}, "effective")

	joined := readAllMembers(t, router, receipt.AssignmentID)
	if len(joined) != 2 || joined[enrolment].Membership != "member" || joined[enrolment].State != "effective" || joined[secondEnrolment].Membership != "member" || joined[secondEnrolment].State == "" {
		t.Fatalf("members after join: %+v", joined)
	}
	if joined[enrolment].DeviceName == nil || *joined[enrolment].DeviceName != "Late member" {
		t.Fatalf("member device name: %+v", joined[enrolment])
	}

	changeMembership("leave", []string{secondEndpoint.String()}, 3)
	tick()
	removal := poll(idle, "RemoveProfile")
	var removed struct{ Command struct{ Identifier string } }
	if err := plist.Unmarshal(removal.Raw, &removed); err != nil || removed.Command.Identifier != identifier {
		t.Fatalf("removal did not name the imported profile: %v", err)
	}
	witness(ack(removal, acknowledgement, "ProfileList"), []any{}, "absent")
	// The withdrawal is still observed by the device queue, but its unit no
	// longer has a current contributor. The group read keeps the roster entry
	// without borrowing that unit's state, route or timestamp.
	left := readAllMembers(t, router, receipt.AssignmentID)
	removedMember, steadyMember := left[enrolment], left[secondEnrolment]
	if len(left) != 2 || removedMember.Membership != "removed" || removedMember.State != "evaluation_pending" ||
		removedMember.SelectedRoute != nil || removedMember.UpdatedAt != nil ||
		steadyMember.Membership != "member" || steadyMember.State != "imperative_install_pending" {
		t.Fatalf("members after leave: %+v", left)
	}
	if missing := layerHTTPRead(t, router, "/api/v1/mdm/layer-assignments/"+uuid.NewString()+"/members"); missing.Code != http.StatusNotFound {
		t.Fatalf("unknown assignment members: %d %s", missing.Code, missing.Body)
	}
	if extra := layerHTTPRead(t, router, "/api/v1/mdm/layer-assignments/"+receipt.AssignmentID.String()+"/members?limit=500"); extra.Code != http.StatusBadRequest {
		t.Fatalf("unbounded member query: %d %s", extra.Code, extra.Body)
	}

	var selected uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT source_assignment_id FROM mdm_layer_generation_entries WHERE enrolment_id=$1 AND canonical_key=$2`, enrolment, "opaque/profile/"+identifier).Scan(&selected); err != nil || selected != receipt.AssignmentID {
		t.Fatalf("delivery did not cite the standing assignment: %s %v", selected, err)
	}

	revisePath := path + "/" + receipt.AssignmentID.String() + "/revisions"
	if stale := layerHTTPWrite(t, router, http.MethodPost, revisePath, `{"state":"retracted","expectedRevision":2}`, "group-import-stale-retract", true); stale.Code != http.StatusConflict || !bytes.Contains(stale.Body.Bytes(), []byte(`"cause":"stale-assignment-revision"`)) {
		t.Fatalf("stale retraction: %d %s", stale.Code, stale.Body)
	}
	const retraction = `{"state":"retracted","expectedRevision":1}`
	const retractionKey = "group-import-retract"
	accepted := layerHTTPWrite(t, router, http.MethodPost, revisePath, retraction, retractionKey, true)
	var revised layercompose.AssignmentRevision
	if accepted.Code != http.StatusAccepted || json.Unmarshal(accepted.Body.Bytes(), &revised) != nil || revised.AssignmentID != receipt.AssignmentID || revised.Revision != 2 {
		t.Fatalf("checked retraction of imported profile: %d %s", accepted.Code, accepted.Body)
	}
	if replay := layerHTTPWrite(t, router, http.MethodPost, revisePath, retraction, retractionKey, true); replay.Code != http.StatusAccepted || replay.Body.String() != accepted.Body.String() {
		t.Fatalf("replayed group retraction: %d %s", replay.Code, replay.Body)
	}
	if gone := layerHTTPRead(t, router, filterPath); gone.Code != http.StatusOK || json.Unmarshal(gone.Body.Bytes(), &assignments) != nil || len(assignments.Items) != 0 || assignments.NextCursor != nil {
		t.Fatalf("retracted row still visible: %d %s", gone.Code, gone.Body)
	}
}

func layerHTTPRead(t *testing.T, router http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

// readAllMembers follows the page cursor to the end. The route's page size is
// one, so a complete answer for two devices needs the cursor to work.
func readAllMembers(t *testing.T, router http.Handler, assignment uuid.UUID) map[uuid.UUID]layercompose.MemberDelivery {
	t.Helper()
	result := map[uuid.UUID]layercompose.MemberDelivery{}
	cursor := ""
	for pages := 0; ; pages++ {
		path := "/api/v1/mdm/layer-assignments/" + assignment.String() + "/members"
		if cursor != "" {
			path += "?cursor=" + cursor
		}
		response := layerHTTPRead(t, router, path)
		if response.Code != http.StatusOK {
			t.Fatalf("members page: %d %s", response.Code, response.Body)
		}
		var page layercompose.MemberPage
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) > 1 || page.AssignmentID != assignment {
			t.Fatalf("member page %+v: %v", page, err)
		}
		for _, item := range page.Items {
			if _, duplicate := result[item.EnrolmentID]; duplicate {
				t.Fatalf("device repeated across pages: %s", item.EnrolmentID)
			}
			result[item.EnrolmentID] = item
		}
		if page.NextCursor == nil {
			return result
		}
		if pages > 5 {
			t.Fatal("member cursor did not end")
		}
		cursor = *page.NextCursor
	}
}
