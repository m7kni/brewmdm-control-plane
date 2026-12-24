package cohort

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// tenantShapeWorkloads is the laptop/server shape: both cohorts enforce the same
// OS version, laptops with a short delay and a visible reminder, servers with a
// longer delay, a later device-local deadline and the interactive reminder hidden.
type tenantShapeWorkloads struct {
	laptopEnforcement, serverEnforcement Proposal
	laptopSettings, serverSettings       Proposal
	serverSettingsSource                 uuid.UUID
}

func (w tenantShapeWorkloads) request() Request {
	return Request{Workloads: []Proposal{w.laptopEnforcement, w.serverEnforcement, w.laptopSettings, w.serverSettings}}
}

func newTenantShapeWorkloads(t *testing.T, s *Service) tenantShapeWorkloads {
	t.Helper()
	serverSettings := updateDeclaration(t, s.pool, softwareupdate.SettingsDeclarationType, "com.example.settings.server", `{"Notifications":false,"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10}}`)
	return tenantShapeWorkloads{
		laptopEnforcement:    updateProposal(updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.update.laptop", enforcementPayload("27.1", "2026-10-20T09:00:00")), "laptop"),
		serverEnforcement:    updateProposal(updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.update.server", enforcementPayload("27.1", "2026-11-01T03:00:00")), "server"),
		laptopSettings:       updateProposal(updateDeclaration(t, s.pool, softwareupdate.SettingsDeclarationType, "com.example.settings.laptop", `{"Notifications":true,"Deferrals":{"MajorPeriodInDays":1,"MinorPeriodInDays":1}}`), "laptop"),
		serverSettings:       updateProposal(serverSettings, "server"),
		serverSettingsSource: serverSettings,
	}
}

// reenrolWithRole moves one enrolment to another cohort the only way the product
// does: a new authenticated profile issuance carrying the other role.
func reenrolWithRole(t *testing.T, h *testdb.Harness, o auth.Session, enrolment uuid.UUID, role string) {
	t.Helper()
	ctx := t.Context()
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	issuance, cert := seedIssuance(t, h, o, channel)
	if err := AnnotateProfileRole(ctx, h.ApplicationPool(), o, issuance, role); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id=$1`, []any{channel}},
		{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, []any{channel, cert}},
	} {
		if _, err = tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func updateDeviceView(t *testing.T, s *Service, o auth.Session, enrolment uuid.UUID) softwareupdate.DeviceView {
	t.Helper()
	view, err := s.UpdatePreview(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range view.Devices {
		if device.ID == enrolment.String() {
			return device
		}
	}
	t.Fatalf("device %s missing from the update preview", enrolment)
	return softwareupdate.DeviceView{}
}

// wireField reads one field of the device as the console receives it, so a
// behaviour the operator is meant to see cannot pass as a Go-only field.
func wireField(t *testing.T, device softwareupdate.DeviceView, path ...string) any {
	t.Helper()
	raw, err := json.Marshal(device)
	if err != nil {
		t.Fatal(err)
	}
	var value any
	if err = json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	for _, key := range path {
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = object[key]
	}
	return value
}

// AC3: moving a Mac from the short-delay cohort to the long-delay cohort must
// not stretch the deadline it already carries, and the operator view must keep
// reporting the deadline actually in force while that change is refused.
func TestMovingADeviceBetweenCohortsCannotSilentlyExtendItsDeadline(t *testing.T) {
	t.Parallel()
	s, h, o, _, device := publicationFixture(t)
	w := newTenantShapeWorkloads(t, s)
	request := w.request()

	// Laptop cohort first: the device carries the short deadline.
	reenrolWithRole(t, h, o, device, "laptop")
	acceptRegression(t, s, o, request, "")
	if v := updateDeviceView(t, s, o, device); v.Role != "laptop" || v.Deadline == nil || v.Deadline.LocalDateTime != "2026-10-20T09:00:00" || v.DelayDays == nil || *v.DelayDays != 1 {
		t.Fatalf("laptop cohort not reproduced: %+v", v)
	}

	// Move it to the server cohort: the later server deadline is an extension.
	reenrolWithRole(t, h, o, device, "server")
	p, err := s.Preview(t.Context(), o, request)
	if err != nil {
		t.Fatal(err)
	}
	if p.Publishable {
		t.Fatalf("moving to the longer-deadline cohort must not publish silently: %+v", p)
	}
	reason, ok := previewReasons(t, s, p.ID, o)["update-deadline-extended"]
	if !ok || !strings.Contains(reason.Detail, "2026-10-20T09:00:00") || !strings.Contains(reason.Detail, "2026-11-01T03:00:00") {
		t.Fatalf("the refusal must name both deadlines: %+v", reason)
	}
	if _, err = s.Publish(t.Context(), o, p.ID, ""); err == nil {
		t.Fatal("blocked cohort move published")
	}
	held := updateDeviceView(t, s, o, device)
	if held.Deadline == nil || held.Deadline.LocalDateTime != "2026-10-20T09:00:00" || held.Enforcement.State != "single" {
		t.Fatalf("the operator view must keep the deadline in force: %+v", held)
	}
	// The operator is told the policies in force belong to the other cohort.
	if got, _ := wireField(t, held, "outsideCohort").([]any); len(got) != 2 {
		t.Fatalf("a moved device must name the policies of its former cohort: %v", wireField(t, held, "outsideCohort"))
	}

	// An exact audited acknowledgement is the only way through.
	if _, err = s.PublishAcknowledged(t.Context(), o, p.ID, "", previewAcknowledgements(t, p)); err != nil {
		t.Fatalf("exact acknowledgement refused: %v", err)
	}
	v := updateDeviceView(t, s, o, device)
	if v.Role != "server" || v.Deadline == nil || v.Deadline.LocalDateTime != "2026-11-01T03:00:00" || v.DelayDays == nil || *v.DelayDays != 10 || v.Notifications != "suppressed" || v.Enforcement.State != "single" {
		t.Fatalf("acknowledged move not reproduced: %+v", v)
	}
	if got, _ := wireField(t, v, "outsideCohort").([]any); len(got) != 0 {
		t.Fatalf("an acknowledged move leaves no policy outside its cohort: %v", got)
	}
}

// AC3: the reverse move shortens the deadline and needs no acknowledgement.
func TestMovingADeviceToTheShorterDeadlineCohortIsNotAnExtension(t *testing.T) {
	t.Parallel()
	s, h, o, _, device := publicationFixture(t)
	w := newTenantShapeWorkloads(t, s)
	request := w.request()
	acceptRegression(t, s, o, request, "")
	reenrolWithRole(t, h, o, device, "laptop")
	p, err := s.Preview(t.Context(), o, request)
	if err != nil || !p.Publishable {
		t.Fatalf("a shorter deadline is not an extension: %+v %v", p, err)
	}
	if _, err = s.Publish(t.Context(), o, p.ID, ""); err != nil {
		t.Fatal(err)
	}
	if v := updateDeviceView(t, s, o, device); v.Role != "laptop" || v.Deadline == nil || v.Deadline.LocalDateTime != "2026-10-20T09:00:00" || v.Notifications != "enabled" {
		t.Fatalf("laptop cohort after the move: %+v", v)
	}
}

// AC3: hiding the reminder is a settings change only. It must leave the
// enforcement revision, its deadline and the enforcement state untouched.
func TestHidingTheReminderKeepsEnforcementActive(t *testing.T) {
	t.Parallel()
	s, _, o, _, device := publicationFixture(t)
	enforcement := updateProposal(updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.update.server", enforcementPayload("27.1", "2026-11-01T03:00:00")), "server")
	settingsSource := updateDeclaration(t, s.pool, softwareupdate.SettingsDeclarationType, "com.example.settings.server", `{"Notifications":true,"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10}}`)
	settings := updateProposal(settingsSource, "server")
	request := Request{Workloads: []Proposal{enforcement, settings}}
	acceptRegression(t, s, o, request, "")
	before := updateDeviceView(t, s, o, device)
	if before.Notifications != "enabled" || before.Enforcement.State != "single" {
		t.Fatalf("starting point: %+v", before)
	}

	reviseUpdateDeclaration(t, s.pool, settingsSource, `{"Notifications":false,"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10}}`)
	p, err := s.Preview(t.Context(), o, request)
	if err != nil || !p.Publishable || p.Counts.Conflicting != 0 {
		t.Fatalf("hiding the reminder must publish without a hold: %+v %v", p, err)
	}
	if _, err = s.Publish(t.Context(), o, p.ID, ""); err != nil {
		t.Fatal(err)
	}
	after := updateDeviceView(t, s, o, device)
	if after.Notifications != "suppressed" {
		t.Fatalf("reminder not reported hidden: %+v", after)
	}
	// A republication mints new revision ids; the enforcement itself must not move.
	if after.Enforcement.State != "single" || len(after.Enforcement.Policies) != 1 || after.Enforcement.Policies[0].WorkloadID != before.Enforcement.Policies[0].WorkloadID || !reflect.DeepEqual(after.Deadline, before.Deadline) || !reflect.DeepEqual(after.Targets[0].Deadline, before.Targets[0].Deadline) || after.Targets[0].TargetOSVersion != before.Targets[0].TargetOSVersion {
		t.Fatalf("hiding the reminder changed enforcement: before=%+v after=%+v", before, after)
	}
	if after.DelayDays == nil || *after.DelayDays != 10 {
		t.Fatalf("delay lost: %+v", after.DelayDays)
	}
	if wireField(t, before, "behaviour", "notifications") != "all" || wireField(t, after, "behaviour", "notifications") != "final-hour-and-restart-countdown" || wireField(t, after, "behaviour", "enforcement") != "active" {
		t.Fatalf("operator behaviours: before=%v after=%v", wireField(t, before, "behaviour"), wireField(t, after, "behaviour"))
	}
}

// AC3: a cohort or policy change cannot leave two enforcements for one target,
// or two settings declarations, effective on one device.
func TestCohortPolicyChangeCannotLeaveTwoUpdatePoliciesOnOneDevice(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*tenantShapeWorkloads){
		"laptop enforcement widened to servers": func(w *tenantShapeWorkloads) { w.laptopEnforcement.Roles = []string{"laptop", "server"} },
		"laptop settings widened to servers":    func(w *tenantShapeWorkloads) { w.laptopSettings.Roles = []string{"laptop", "server"} },
		"server enforcement made cohort-wide": func(w *tenantShapeWorkloads) {
			w.serverEnforcement.Roles = nil
			w.serverEnforcement.IncludeGroups = []string{groups.AllMacOSDevices}
		},
		"server settings made cohort-wide": func(w *tenantShapeWorkloads) {
			w.serverSettings.Roles = nil
			w.serverSettings.IncludeGroups = []string{groups.AllMacOSDevices}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s, h, o, _, _ := publicationFixture(t)
			additionalRoleTarget(t, h, o, "laptop")
			w := newTenantShapeWorkloads(t, s)
			acceptRegression(t, s, o, w.request(), "")
			change(&w)
			p, err := s.Preview(t.Context(), o, w.request())
			if err != nil {
				t.Fatal(err)
			}
			if p.Publishable || p.Counts.Conflicting == 0 {
				t.Fatalf("two update policies would be effective on one device: %+v", p)
			}
			if _, ok := previewReasons(t, s, p.ID, o)["workload-resource-conflict"]; !ok {
				t.Fatalf("exclusive update-policy conflict not reported")
			}
		})
	}
}

// An explicit per-device inclusion overrides the role selection, so a Mac that a
// laptop-only enforcement includes by exception is inside that policy's cohort.
func TestUpdatePreviewDoesNotCallAnIncludedByExceptionPolicyForeign(t *testing.T) {
	t.Parallel()
	s, _, o, _, device := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.update.laptop", enforcementPayload("27.1", "2026-10-20T09:00:00"))
	proposal := updateProposal(source, "laptop")
	proposal.Exceptions = map[string]bool{device.String(): true}
	acceptRegression(t, s, o, Request{Workloads: []Proposal{proposal}}, "")
	v := updateDeviceView(t, s, o, device)
	if v.Role != "server" || v.Enforcement.State != "single" {
		t.Fatalf("the exception did not include the server-role Mac: %+v", v)
	}
	if got, _ := wireField(t, v, "outsideCohort").([]any); len(got) != 0 {
		t.Fatalf("included by exception, yet named foreign: %v", got)
	}
}
