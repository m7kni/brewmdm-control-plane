package mdmreadsuite

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const updateEnforcementType = "com.apple.configuration.softwareupdate.enforcement.specific"

type updateGuardRoutes struct {
	t         *testing.T
	harness   *testdb.Harness
	router    *chi.Mux
	identity  mountedSyncIdentity
	keyNumber int
}

func newUpdateGuardRoutes(t *testing.T) *updateGuardRoutes {
	t.Helper()
	harness := startMDMDeclarationSyncHarness(t)
	ctx := context.Background()
	identity := seedMountedSyncIdentity(ctx, t, harness, 0, struct {
		name       string
		role       string
		stale      bool
		disabled   bool
		unproved   bool
		wrongScope bool
		want       int
	}{name: "update guard owner", role: "owner"})
	service := declarative.NewOperatorService(harness.ApplicationPool(), audit.NewPostgresAppender(), false)
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeclarationRoutes(router, httpapi.MDMDeclarationRoutesConfig{
		Sessions: auth.NewStore(harness.ApplicationPool()), Authority: service, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	g := &updateGuardRoutes{t: t, harness: harness, router: router, identity: identity}
	g.enable(identity.enrolment)
	return g
}

func (g *updateGuardRoutes) enable(enrolment uuid.UUID) {
	g.t.Helper()
	if err := declarative.NewPostgresEngine(g.harness.ApplicationPool(), false).Enable(context.Background(), enrolment, g.identity.session.UserID); err != nil {
		g.t.Fatal(err)
	}
}

// enrolment adds another supervised macOS enrolment the owner may target.
func (g *updateGuardRoutes) enrolment(name string) uuid.UUID {
	g.t.Helper()
	ctx := context.Background()
	id := uuid.New()
	channel := "update-guard-" + name + "-" + id.String()
	if _, err := g.harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ($1, 'macOS', '26.0', 'macos', 'Mac')`, channel); err != nil {
		g.t.Fatal(err)
	}
	if _, err := g.harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $2, 'device', 'com.example.mounted-sync', 'magic', 'aa', true, 1, true)`, id, channel); err != nil {
		g.t.Fatal(err)
	}
	g.enable(id)
	return id
}

func (g *updateGuardRoutes) post(path string, body map[string]any) *httptest.ResponseRecorder {
	g.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		g.t.Fatal(err)
	}
	g.keyNumber++
	request := mountedSyncRequest(g.identity)
	request.URL.Path = path
	request.Body = io.NopCloser(strings.NewReader(string(raw)))
	request.ContentLength = int64(len(raw))
	request.Header.Set("Idempotency-Key", "update-guard-request-"+strconv.Itoa(g.keyNumber))
	response := httptest.NewRecorder()
	g.router.ServeHTTP(response, request)
	return response
}

// save creates (declarationID == "") or revises a declaration and returns the
// status and, on success, the declaration ID.
func (g *updateGuardRoutes) save(declarationID, declarationType, identifier, payload string, enrolments ...uuid.UUID) (int, string) {
	g.t.Helper()
	ids := []string{}
	for _, enrolment := range enrolments {
		ids = append(ids, enrolment.String())
	}
	body := map[string]any{"class": "configuration", "type": declarationType, "identifier": identifier, "payload": base64.StdEncoding.EncodeToString([]byte(payload)), "enrolmentIds": ids}
	if declarationID != "" {
		body["declarationId"] = declarationID
	}
	response := g.post("/api/v1/mdm/declarations", body)
	if response.Code != http.StatusOK {
		return response.Code, ""
	}
	var saved struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &saved); err != nil {
		g.t.Fatal(err)
	}
	return response.Code, saved.DeclarationID
}

func (g *updateGuardRoutes) mustSave(declarationID, declarationType, identifier, payload string, enrolments ...uuid.UUID) string {
	g.t.Helper()
	code, id := g.save(declarationID, declarationType, identifier, payload, enrolments...)
	if code != http.StatusOK {
		g.t.Fatalf("save %s status=%d, want 200", identifier, code)
	}
	return id
}

func (g *updateGuardRoutes) assign(declarationID string, enrolment uuid.UUID) int {
	g.t.Helper()
	return g.post("/api/v1/mdm/declarations/assignments", map[string]any{"declarationId": declarationID, "enrolmentId": enrolment.String()}).Code
}

// currentPayload is what every assigned device receives at its next sync.
func (g *updateGuardRoutes) currentPayload(declarationID string) map[string]any {
	g.t.Helper()
	var raw []byte
	if err := g.harness.ApplicationPool().QueryRow(context.Background(), `SELECT r.payload FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, declarationID).Scan(&raw); err != nil {
		g.t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		g.t.Fatal(err)
	}
	return payload
}

func (g *updateGuardRoutes) assignments(enrolment uuid.UUID) int {
	g.t.Helper()
	var count int
	if err := g.harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1`, enrolment).Scan(&count); err != nil {
		g.t.Fatal(err)
	}
	return count
}

func enforcement(version, deadline string) string {
	return `{"TargetOSVersion":"` + version + `","TargetLocalDateTime":"` + deadline + `"}`
}

func enforcementBuild(version, build, deadline string) string {
	return `{"TargetOSVersion":"` + version + `","TargetBuildVersion":"` + build + `","TargetLocalDateTime":"` + deadline + `"}`
}

func TestMDMDeclarationSaveRefusesASilentDeadlineExtension(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	id := g.mustSave("", updateEnforcementType, "com.example.update.guard", enforcement("27.1", "2026-12-01T18:00:00"), device)

	if code, _ := g.save(id, updateEnforcementType, "com.example.update.guard", enforcement("27.1", "2026-12-15T18:00:00")); code != http.StatusConflict {
		t.Fatalf("later deadline for the same target OS status=%d, want 409", code)
	}
	if got := g.currentPayload(id)["TargetLocalDateTime"]; got != "2026-12-01T18:00:00" {
		t.Fatalf("refused extension still moved the assigned deadline to %v", got)
	}
	if code, _ := g.save(id, updateEnforcementType, "com.example.update.guard", enforcement("27.1.0", "2026-12-15T18:00:00")); code != http.StatusConflict {
		t.Fatalf("equivalent version spelling with a later deadline status=%d, want 409", code)
	}

	g.mustSave(id, updateEnforcementType, "com.example.update.guard", enforcement("27.1", "2026-11-20T18:00:00"))
	g.mustSave(id, updateEnforcementType, "com.example.update.guard", enforcement("27.2", "2027-01-10T18:00:00"))
	if code, _ := g.save(id, updateEnforcementType, "com.example.update.guard", enforcement("27.2", "2027-01-11T18:00:00")); code != http.StatusConflict {
		t.Fatalf("extension after a retarget status=%d, want 409", code)
	}
	if got := g.currentPayload(id); got["TargetOSVersion"] != "27.2" || got["TargetLocalDateTime"] != "2027-01-10T18:00:00" {
		t.Fatalf("current revision after the refused extension: %v", got)
	}
}

func TestMDMDeclarationSaveRefusesUnparseableUpdateValues(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	id := g.mustSave("", updateEnforcementType, "com.example.update.unparseable", enforcement("27.1", "2026-12-01T18:00:00"), device)
	cases := map[string]string{
		"suffixed version":  `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"offset deadline":   `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00Z"}`,
		"numeric deadline":  `{"TargetOSVersion":"27.1","TargetLocalDateTime":20261201}`,
		"missing deadline":  `{"TargetOSVersion":"27.1"}`,
		"impossible date":   `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-02-30T18:00:00"}`,
		"fractional second": `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00.5"}`,
		"empty build":       `{"TargetOSVersion":"27.1","TargetBuildVersion":"","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"malformed build":   `{"TargetOSVersion":"27.1","TargetBuildVersion":"25b100","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
	}
	for name, payload := range cases {
		if code, _ := g.save(id, updateEnforcementType, "com.example.update.unparseable", payload); code != http.StatusBadRequest {
			t.Fatalf("%s while assigned status=%d, want 400", name, code)
		}
		if got := g.currentPayload(id)["TargetLocalDateTime"]; got != "2026-12-01T18:00:00" {
			t.Fatalf("%s replaced the readable deadline with %v", name, got)
		}
	}
	for name, payload := range cases {
		fresh := g.enrolment("unparseable-create")
		if code, _ := g.save("", updateEnforcementType, "com.example.update.unparseable.create."+strings.ReplaceAll(name, " ", "-"), payload, fresh); code != http.StatusBadRequest {
			t.Fatalf("%s on create status=%d, want 400", name, code)
		}
	}
}

// Apple allows several enforcement.specific declarations on a device; only two
// for the same target compete (same OS version, and the same build when either
// sets one). See updateenforcement.SameTarget.
func TestMDMDeclarationAssignRefusesASameTargetUpdateEnforcement(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	g.mustSave("", updateEnforcementType, "com.example.update.first", enforcement("27.1", "2026-12-01T18:00:00"), device)
	other := g.enrolment("second")
	second := g.mustSave("", updateEnforcementType, "com.example.update.second", enforcement("27.1.0", "2026-11-01T18:00:00"), other)
	built := g.mustSave("", updateEnforcementType, "com.example.update.built", enforcementBuild("27.1", "25B100", "2026-11-01T18:00:00"), other, device)
	builtTwin := g.mustSave("", updateEnforcementType, "com.example.update.built-twin", enforcementBuild("27.1", "25B100", "2026-10-01T18:00:00"), g.enrolment("built-twin"))

	before := g.assignments(device)
	if code := g.assign(second, device); code != http.StatusConflict {
		t.Fatalf("assigning a same-version enforcement status=%d, want 409", code)
	}
	if code := g.assign(builtTwin, device); code != http.StatusConflict {
		t.Fatalf("assigning a same-version same-build enforcement status=%d, want 409", code)
	}
	if after := g.assignments(device); after != before {
		t.Fatalf("refused enforcement left %d assignments, want %d", after, before)
	}
	_ = built
}

func TestMDMDeclarationSaveRefusesASameTargetUpdateEnforcement(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	g.mustSave("", updateEnforcementType, "com.example.update.first", enforcement("27.1", "2026-12-01T18:00:00"), device)
	other := g.enrolment("second")
	second := g.mustSave("", updateEnforcementType, "com.example.update.second", enforcement("27.2", "2026-11-01T18:00:00"), other)

	before := g.assignments(device)
	if code, _ := g.save("", updateEnforcementType, "com.example.update.third", enforcement("27.1", "2026-11-01T18:00:00"), device); code != http.StatusConflict {
		t.Fatalf("saving a same-target enforcement onto an enforced device status=%d, want 409", code)
	}
	if code, _ := g.save(second, updateEnforcementType, "com.example.update.second", enforcement("27.1.0", "2026-10-01T18:00:00"), device); code != http.StatusConflict {
		t.Fatalf("revising an enforcement to the same target onto an enforced device status=%d, want 409", code)
	}
	if after := g.assignments(device); after != before {
		t.Fatalf("refused enforcement left %d assignments, want %d", after, before)
	}
	if got := g.currentPayload(second); got["TargetOSVersion"] != "27.2" || got["TargetLocalDateTime"] != "2026-11-01T18:00:00" {
		t.Fatalf("refused revision changed the other device's enforcement to %v", got)
	}
	// Both already assigned: a retarget that would make the two collide.
	if code := g.assign(second, device); code != http.StatusOK {
		t.Fatalf("different-target assign status=%d, want 200", code)
	}
	if code, _ := g.save(second, updateEnforcementType, "com.example.update.second", enforcement("27.1", "2026-10-01T18:00:00")); code != http.StatusConflict {
		t.Fatalf("retargeting onto the other enforcement's target status=%d, want 409", code)
	}
}

func TestMDMDeclarationAllowsAnEnforcementForADifferentTarget(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	base := g.mustSave("", updateEnforcementType, "com.example.update.base", enforcement("27.1", "2026-12-01T18:00:00"), device)
	if code, _ := g.save("", updateEnforcementType, "com.example.update.supplemental", enforcementBuild("27.1", "25B100", "2026-12-10T18:00:00"), device); code != http.StatusOK {
		t.Fatalf("supplemental build beside its base version status=%d, want 200", code)
	}
	other := g.enrolment("next-version")
	next := g.mustSave("", updateEnforcementType, "com.example.update.next", enforcement("27.2", "2027-01-10T18:00:00"), other)
	if code := g.assign(next, device); code != http.StatusOK {
		t.Fatalf("different OS version beside an enforcement status=%d, want 200", code)
	}
	if got := g.assignments(device); got != 3 {
		t.Fatalf("device has %d enforcements, want 3", got)
	}
	// The deadline rule still holds per target.
	if code, _ := g.save(base, updateEnforcementType, "com.example.update.base", enforcement("27.1", "2026-12-20T18:00:00")); code != http.StatusConflict {
		t.Fatalf("extension of the base target beside a supplemental status=%d, want 409", code)
	}
	g.mustSave(base, updateEnforcementType, "com.example.update.base", enforcement("27.1", "2026-11-20T18:00:00"))
	if code, _ := g.save(next, updateEnforcementType, "com.example.update.next", enforcement("27.2", "2027-01-20T18:00:00")); code != http.StatusConflict {
		t.Fatalf("extension of the next-version target status=%d, want 409", code)
	}
}

// An enforcement with no assignment holds no device deadline, so revising it
// later while adding enrolments is allowed; the target rule still applies to
// the new enrolments.
func TestMDMDeclarationSaveRevisesAnUnassignedEnforcementLater(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	id := g.mustSave("", updateEnforcementType, "com.example.update.parked", enforcement("27.1", "2026-12-01T18:00:00"), device)
	if code := g.post("/api/v1/mdm/declarations/unassignments", map[string]any{"declarationId": id, "enrolmentId": device.String()}).Code; code != http.StatusOK {
		t.Fatalf("unassign status=%d", code)
	}
	enforced := g.enrolment("enforced")
	g.mustSave("", updateEnforcementType, "com.example.update.resident", enforcement("27.1", "2026-11-01T18:00:00"), enforced)
	if code, _ := g.save(id, updateEnforcementType, "com.example.update.parked", enforcement("27.1", "2026-12-20T18:00:00"), enforced); code != http.StatusConflict {
		t.Fatalf("adding a same-target enrolment status=%d, want 409", code)
	}
	fresh := g.enrolment("fresh")
	g.mustSave(id, updateEnforcementType, "com.example.update.parked", enforcement("27.1", "2026-12-20T18:00:00"), fresh)
	if got := g.currentPayload(id)["TargetLocalDateTime"]; got != "2026-12-20T18:00:00" {
		t.Fatalf("unassigned revision not applied: %v", got)
	}
}

// Declarations that are not update enforcements keep their behaviour on a
// device that already has one, and an unassigned-elsewhere enforcement can
// still be revised.
func TestMDMDeclarationUpdateGuardLeavesUnrelatedSavesAlone(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	g.mustSave("", updateEnforcementType, "com.example.update.only", enforcement("27.1", "2026-12-01T18:00:00"), device)

	settings := g.mustSave("", "com.apple.configuration.softwareupdate.settings", "com.example.update.settings", `{"Notifications":true,"Deferrals":{"MajorPeriodInDays":1}}`, device)
	g.mustSave(settings, "com.apple.configuration.softwareupdate.settings", "com.example.update.settings", `{"Notifications":false,"Deferrals":{"MajorPeriodInDays":10}}`)
	passcode := g.mustSave("", "com.apple.configuration.passcode.settings", "com.example.passcode", `{"MinimumLength":6}`, device)
	g.mustSave(passcode, "com.apple.configuration.passcode.settings", "com.example.passcode", `{"MinimumLength":8}`)
	other := g.enrolment("unrelated")
	if code := g.assign(passcode, other); code != http.StatusOK {
		t.Fatalf("assigning an unrelated declaration status=%d, want 200", code)
	}
	if code := g.assign(settings, other); code != http.StatusOK {
		t.Fatalf("assigning update settings status=%d, want 200", code)
	}
	enforced := g.enrolment("enforced")
	id := g.mustSave("", updateEnforcementType, "com.example.update.elsewhere", enforcement("27.1", "2026-12-01T18:00:00"), enforced)
	g.mustSave(id, updateEnforcementType, "com.example.update.elsewhere", enforcement("27.1", "2026-12-01T09:00:00"))
	if code := g.assign(id, other); code != http.StatusOK {
		t.Fatalf("first enforcement on a device status=%d, want 200", code)
	}
}

// A row stored before Save validated update values can still be unreadable.
// Any change to it while assigned is refused, because it cannot be shown not
// to extend the deadline the device already holds.
func TestMDMDeclarationSaveRefusesChangesToAnUnreadableAssignedEnforcement(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	id := g.mustSave("", updateEnforcementType, "com.example.update.legacy", enforcement("27.1", "2026-12-01T18:00:00"), device)
	legacy := uuid.New()
	ctx := context.Background()
	if _, err := g.harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES ($1,$2,$3)`, legacy, id, `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-01T18:00:00"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := g.harness.ApplicationPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, id, legacy); err != nil {
		t.Fatal(err)
	}
	if code, _ := g.save(id, updateEnforcementType, "com.example.update.legacy", enforcement("27.1", "2026-12-20T18:00:00")); code != http.StatusConflict {
		t.Fatalf("change to an unreadable assigned enforcement status=%d, want 409", code)
	}
	if got := g.currentPayload(id)["TargetOSVersion"]; got != "27.1 (a)" {
		t.Fatalf("refused change replaced the current revision: %v", got)
	}
}

// An in-place revision is a replacement, compared by OS version only.
// Adding a build with a later deadline is refused, so the round trip back to
// the version alone cannot launder the extension.
func TestMDMDeclarationSaveRefusesABuildChangeThatExtendsTheDeadline(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	device := g.identity.enrolment
	id := g.mustSave("", updateEnforcementType, "com.example.update.inplace", enforcement("27.1", "2026-12-01T18:00:00"), device)
	if code, _ := g.save(id, updateEnforcementType, "com.example.update.inplace", enforcementBuild("27.1", "25B100", "2026-12-20T18:00:00")); code != http.StatusConflict {
		t.Fatalf("in-place build added with a later deadline status=%d, want 409", code)
	}
	if code, _ := g.save(id, updateEnforcementType, "com.example.update.inplace", enforcement("27.1", "2026-12-20T18:00:00")); code != http.StatusConflict {
		t.Fatalf("round trip back to the version alone status=%d, want 409", code)
	}
	if got := g.currentPayload(id); got["TargetLocalDateTime"] != "2026-12-01T18:00:00" || got["TargetBuildVersion"] != nil {
		t.Fatalf("assigned deadline moved: %v", got)
	}
	// An earlier deadline with a build is allowed, and the build then cannot be
	// dropped or changed to move it later either.
	g.mustSave(id, updateEnforcementType, "com.example.update.inplace", enforcementBuild("27.1", "25B100", "2026-11-20T18:00:00"))
	for name, payload := range map[string]string{
		"build dropped": enforcement("27.1", "2026-11-25T18:00:00"),
		"build changed": enforcementBuild("27.1", "25B200", "2026-11-25T18:00:00"),
	} {
		if code, _ := g.save(id, updateEnforcementType, "com.example.update.inplace", payload); code != http.StatusConflict {
			t.Fatalf("%s with a later deadline status=%d, want 409", name, code)
		}
	}
}
