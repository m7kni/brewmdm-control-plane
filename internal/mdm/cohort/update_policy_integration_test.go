package cohort

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

func updateDeclaration(t *testing.T, pool *pgxpool.Pool, declarationType, identifier, payload string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier)VALUES($1,'configuration',$2,$3)`, id, declarationType, identifier); err != nil {
		t.Fatal(err)
	}
	reviseUpdateDeclaration(t, pool, id, payload)
	return id
}
func reviseUpdateDeclaration(t *testing.T, pool *pgxpool.Pool, id uuid.UUID, payload string) {
	t.Helper()
	revision := uuid.New()
	if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)VALUES($1,$2,$3)`, revision, id, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, id, revision); err != nil {
		t.Fatal(err)
	}
}
func enforcementPayload(version, deadline string) string {
	return `{"TargetOSVersion":"` + version + `","TargetLocalDateTime":"` + deadline + `"}`
}
func updateProposal(source uuid.UUID, roles ...string) Proposal {
	return Proposal{Workload: Workload{ID: uuid.NewString(), Kind: UpdateWorkload, Roles: roles}, SourceID: source.String()}
}
func previewReasons(t *testing.T, s *Service, id string, owner auth.Session) map[string]Reason {
	t.Helper()
	page, err := s.PreviewPage(t.Context(), owner, id, "")
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]Reason{}
	for _, item := range page.Items {
		for _, reason := range item.Reasons {
			result[reason.Code] = reason
		}
	}
	return result
}

func TestNativeUpdateDeclarationHoldsASecondCohortEnforcement(t *testing.T) {
	t.Parallel()
	s, h, o, _, enrolment := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	native := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.native.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	if err := engine.Assign(t.Context(), native, enrolment); err != nil {
		t.Fatal(err)
	}
	proposed := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{updateProposal(proposed, "server")}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Publishable || p.Counts.Conflicting != 1 || p.Counts.Included != 0 {
		t.Fatalf("a second enforcement on one device must be held at preview: %+v", p)
	}
	reasons := previewReasons(t, s, p.ID, o)
	if _, ok := reasons["workload-resource-conflict"]; !ok {
		t.Fatalf("exclusive update-policy resource conflict not reported: %+v", reasons)
	}
	if r, ok := reasons["conflict-participant-native-assignment"]; !ok || !strings.Contains(r.Detail, enrolment.String()) {
		t.Fatalf("native competing enforcement not named: %+v", reasons)
	}
	// The same cohort workload alone, with the native enforcement removed, is fine.
	if err = engine.Unassign(t.Context(), native, enrolment); err != nil {
		t.Fatal(err)
	}
	p, err = s.Preview(t.Context(), o, Request{Workloads: []Proposal{updateProposal(proposed, "server")}})
	if err != nil || !p.Publishable || p.Counts.Included != 1 {
		t.Fatalf("single enforcement held: %+v %v", p, err)
	}
}

func TestMaterialisedCohortEnforcementDoesNotConflictWithItself(t *testing.T) {
	t.Parallel()
	s, h, o, _, _ := publicationFixture(t)
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	request := Request{Workloads: []Proposal{updateProposal(source, "server")}}
	_, item := acceptRegression(t, s, o, request, "")
	if err := s.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(t.Context(), o, request)
	if err != nil || !p.Publishable || p.Counts.Conflicting != 0 {
		t.Fatalf("its own materialised native assignment must not read as a second enforcement: %+v %v", p, err)
	}
}

func TestPolicyEditThatExtendsADeadlineIsHeldButShorteningIsNot(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	request := Request{Workloads: []Proposal{updateProposal(source, "server")}}
	acceptRegression(t, s, o, request, "")

	reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.1", "2026-12-15T18:00:00"))
	p, err := s.Preview(t.Context(), o, request)
	if err != nil {
		t.Fatal(err)
	}
	if p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("a later deadline for the same target must not publish silently: %+v", p)
	}
	reason, ok := previewReasons(t, s, p.ID, o)["update-deadline-extended"]
	if !ok || !strings.Contains(reason.Detail, "2026-12-01T18:00:00") || !strings.Contains(reason.Detail, "2026-12-15T18:00:00") {
		t.Fatalf("the refusal must name both deadlines: %+v", reason)
	}
	if _, err = s.Publish(t.Context(), o, p.ID, ""); err == nil {
		t.Fatal("blocked extension published")
	}

	reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.1", "2026-11-20T18:00:00"))
	p, err = s.Preview(t.Context(), o, request)
	if err != nil || !p.Publishable || p.Counts.Included != 1 {
		t.Fatalf("an earlier deadline is not an extension: %+v %v", p, err)
	}
	reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.2", "2027-02-01T18:00:00"))
	p, err = s.Preview(t.Context(), o, request)
	if err != nil || !p.Publishable {
		t.Fatalf("a different target OS is a retarget, not an extension: %+v %v", p, err)
	}
}

func TestReplacementWorkloadCannotExtendTheRetainedDeadline(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	first := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.first", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	retained := updateProposal(first, "server")
	acceptRegression(t, s, o, Request{Workloads: []Proposal{retained}}, "")

	later := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.second", enforcementPayload("27.1", "2026-12-20T18:00:00"))
	withdrawn := retained
	withdrawn.Roles = []string{"laptop"}
	p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{withdrawn, updateProposal(later, "server")}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("swapping to a new workload must not launder a deadline extension: %+v", p)
	}
	if _, ok := previewReasons(t, s, p.ID, o)["update-deadline-extended"]; !ok {
		t.Fatal("replacement extension not attributed")
	}
	sooner := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.third", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	p, err = s.Preview(t.Context(), o, Request{Workloads: []Proposal{withdrawn, updateProposal(sooner, "server")}})
	if err != nil || !p.Publishable {
		t.Fatalf("an equal deadline replacement is allowed: %+v %v", p, err)
	}
}

func seedBootstrapFact(t *testing.T, s *Service, enrolment uuid.UUID, value string) {
	t.Helper()
	command := uuid.New()
	if _, err := s.pool.Exec(t.Context(), `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,'SecurityInfo','x',clock_timestamp()+interval '1 day')`, command, command.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(t.Context(), `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES ($1,$2,'SecurityInfo','SecurityInfo/SecurityInfo/BootstrapTokenRequiredForSoftwareUpdate',$3::jsonb,clock_timestamp()-interval '1 hour')`, enrolment, command, value); err != nil {
		t.Fatal(err)
	}
}
func seedBootstrapEscrow(t *testing.T, s *Service, enrolment uuid.UUID) {
	t.Helper()
	if _, err := s.pool.Exec(t.Context(), `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) SELECT $1,device_channel_id,'bootstrap',1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex') FROM mdm_enrolments WHERE id=$2`, uuid.New(), enrolment); err != nil {
		t.Fatal(err)
	}
}

func TestUpdatePreviewExplainsLaptopAndServerCohortsReadOnly(t *testing.T) {
	t.Parallel()
	s, h, o, _, server := publicationFixture(t)
	laptop := additionalRoleTarget(t, h, o, "laptop")
	pool := s.pool
	lap := updateProposal(updateDeclaration(t, pool, softwareupdate.EnforcementDeclarationType, "com.example.update.laptop", enforcementPayload("27.1", "2026-10-20T09:00:00")), "laptop")
	srv := updateProposal(updateDeclaration(t, pool, softwareupdate.EnforcementDeclarationType, "com.example.update.server", enforcementPayload("27.1", "2026-11-01T03:00:00")), "server")
	lapSettings := updateProposal(updateDeclaration(t, pool, softwareupdate.SettingsDeclarationType, "com.example.settings.laptop", `{"Notifications":true,"Deferrals":{"MajorPeriodInDays":1,"MinorPeriodInDays":1}}`), "laptop")
	srvSettings := updateProposal(updateDeclaration(t, pool, softwareupdate.SettingsDeclarationType, "com.example.settings.server", `{"Notifications":false,"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10}}`), "server")
	acceptRegression(t, s, o, Request{Workloads: []Proposal{lap, srv, lapSettings, srvSettings}}, "")
	seedBootstrapFact(t, s, server, "true")
	seedBootstrapFact(t, s, laptop, "true")
	seedBootstrapEscrow(t, s, laptop)

	var before int
	if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_commands)+(SELECT count(*) FROM mdm_declaration_assignments)+(SELECT count(*) FROM mdm_cohort_outbox)`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	view, err := s.UpdatePreview(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	var after int
	if err = pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_commands)+(SELECT count(*) FROM mdm_declaration_assignments)+(SELECT count(*) FROM mdm_cohort_outbox)`).Scan(&after); err != nil || after != before {
		t.Fatalf("the preview wrote or queued something: %d -> %d %v", before, after, err)
	}
	if len(view.Policies) != 4 || len(view.Devices) != 2 || !view.Complete {
		t.Fatalf("preview shape: %d policies, %d devices, complete=%v", len(view.Policies), len(view.Devices), view.Complete)
	}
	byID := map[string]softwareupdate.DeviceView{}
	for _, device := range view.Devices {
		byID[device.ID] = device
	}
	l, v := byID[laptop.String()], byID[server.String()]
	if l.Role != "laptop" || v.Role != "server" {
		t.Fatalf("roles: %q %q", l.Role, v.Role)
	}
	if l.DelayDays == nil || *l.DelayDays != 1 || v.DelayDays == nil || *v.DelayDays != 10 {
		t.Fatalf("delay policies: %v %v", l.DelayDays, v.DelayDays)
	}
	if l.Deadline == nil || l.Deadline.LocalDateTime != "2026-10-20T09:00:00" || v.Deadline == nil || v.Deadline.LocalDateTime != "2026-11-01T03:00:00" {
		t.Fatalf("deadlines: %+v %+v", l.Deadline, v.Deadline)
	}
	if l.Notifications != "enabled" || v.Notifications != "suppressed" || l.Enforcement.State != "single" || v.Enforcement.State != "single" {
		t.Fatalf("behaviours: %+v %+v", l, v)
	}
	if l.BootstrapToken.State != "escrowed" || v.BootstrapToken.State != "missing" || !v.BootstrapToken.BlocksEnforcement {
		t.Fatalf("bootstrap readiness: %+v %+v", l.BootstrapToken, v.BootstrapToken)
	}
	// No DDM status was ever reported by these devices: unknown, never applicable.
	if l.OS.State != "unknown" || l.Applicability.State != "unknown" || v.Applicability.State != "unknown" {
		t.Fatalf("unreported devices must stay unknown: %+v %+v", l.Applicability, v.Applicability)
	}
	if view.Catalogue.State != "unavailable" {
		t.Fatalf("no catalogue has been polled: %+v", view.Catalogue)
	}
}

func TestUpdatePreviewRefusesNonOperatorsAndReportsNothingWithoutPolicies(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	view, err := s.UpdatePreview(t.Context(), o)
	if err != nil || len(view.Policies) != 0 || !view.Complete {
		t.Fatalf("empty preview: %+v %v", view, err)
	}
	if len(view.Devices) != 1 || view.Devices[0].Enforcement.State != "none" || view.Devices[0].BootstrapToken.State != "unknown" || view.Devices[0].Applicability.State != "no-enforcement" {
		t.Fatalf("an unmanaged device must be unknown/none: %+v", view.Devices)
	}
	if _, err = s.UpdatePreview(t.Context(), auth.Session{}); err == nil {
		t.Fatal("anonymous session read the preview")
	}
}

func TestUpdatePreviewTreatsNonBooleanBootstrapFactAsUnknown(t *testing.T) {
	t.Parallel()
	s, _, o, _, enrolment := publicationFixture(t)
	for _, value := range []string{"null", `"true"`, "1"} {
		if _, err := s.pool.Exec(t.Context(), `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1`, enrolment); err != nil {
			t.Fatal(err)
		}
		seedBootstrapFact(t, s, enrolment, value)
		view, err := s.UpdatePreview(t.Context(), o)
		if err != nil || len(view.Devices) != 1 {
			t.Fatalf("%s: %+v %v", value, view, err)
		}
		got := view.Devices[0].BootstrapToken
		if got.State != "unknown" || got.Required != nil || !got.BlocksEnforcement {
			t.Fatalf("fact %s must read unknown, never not-required: %+v", value, got)
		}
	}
}

// Generic declaration Save reads update values with the same parser the cohort
// holds use, so an unparseable enforcement is refused before it is stored.
// Rows stored before that guard are still held below.
func TestDeclarationSaveRefusesUnparseableUpdateValues(t *testing.T) {
	t.Parallel()
	_, h, _, _, enrolment := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	for name, payload := range map[string]string{
		"suffixed version": `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"offset deadline":  `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00Z"}`,
		"numeric deadline": `{"TargetOSVersion":"27.1","TargetLocalDateTime":20261201}`,
		"missing deadline": `{"TargetOSVersion":"27.1"}`,
	} {
		_, err := engine.Save(t.Context(), declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: softwareupdate.EnforcementDeclarationType, Identifier: "com.example.unparseable." + uuid.NewString(), Payload: []byte(payload), EnrolmentIDs: []uuid.UUID{enrolment}})
		if !errors.Is(err, declarative.ErrUpdateEnforcementInvalid) || errors.Is(err, declarative.ErrOperatorConflict) {
			t.Fatalf("Save of %s: %v, want the update-enforcement validation refusal", name, err)
		}
	}
}

// A cohort-materialised enforcement is an assignment of its source declaration,
// so editing that declaration reaches every cohort device at its next sync.
// Save must not move their deadline later, and a native assignment must not add
// a second enforcement beside it.
func TestDeclarationSaveAndAssignGuardCohortMaterialisedEnforcement(t *testing.T) {
	t.Parallel()
	s, h, o, _, enrolment := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	s.WithMaterializer(Materializer{Declarations: engine})
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	_, item := acceptRegression(t, s, o, Request{Workloads: []Proposal{updateProposal(source, "server")}}, "")
	if err := s.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	var materialised bool
	if err := s.pool.QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND cohort_workload_id IS NOT NULL)`, source, enrolment).Scan(&materialised); err != nil || !materialised {
		t.Fatalf("cohort enforcement not materialised as an assignment: %v %v", materialised, err)
	}
	revise := func(payload string) error {
		_, err := engine.Save(t.Context(), declarative.SaveRequest{DeclarationID: source, DeclarationType: softwareupdate.EnforcementDeclarationType, Identifier: "com.example.cohort.update", Payload: []byte(payload)})
		return err
	}
	if err := revise(enforcementPayload("27.1", "2026-12-15T18:00:00")); !errors.Is(err, declarative.ErrUpdateDeadlineExtended) || !errors.Is(err, declarative.ErrOperatorConflict) {
		t.Fatalf("extension of a cohort device's deadline: %v", err)
	}
	if err := revise(enforcementPayload("27.1", "2026-11-20T18:00:00")); err != nil {
		t.Fatalf("an earlier deadline is not an extension: %v", err)
	}
	if err := revise(enforcementPayload("27.2", "2027-02-01T18:00:00")); err != nil {
		t.Fatalf("a different target OS is a retarget: %v", err)
	}
	native := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.native.update", enforcementPayload("27.2", "2027-01-01T18:00:00"))
	if err := engine.Assign(t.Context(), native, enrolment); !errors.Is(err, declarative.ErrSecondUpdateEnforcement) {
		t.Fatalf("same-target native enforcement beside a cohort enforcement: %v", err)
	}
	supplemental := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.native.supplemental", `{"TargetOSVersion":"27.2","TargetBuildVersion":"25C100","TargetLocalDateTime":"2027-01-05T18:00:00"}`)
	if err := engine.Assign(t.Context(), supplemental, enrolment); err != nil {
		t.Fatalf("supplemental-build native enforcement beside a cohort enforcement: %v", err)
	}
}

// Apple allows several enforcement.specific declarations per device, so the
// cohort holds only an enforcement for the same target as a live one.
func TestCohortPreviewAllowsAnEnforcementForADifferentTarget(t *testing.T) {
	t.Parallel()
	s, h, o, _, enrolment := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	native := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.native.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	if err := engine.Assign(t.Context(), native, enrolment); err != nil {
		t.Fatal(err)
	}
	for name, payload := range map[string]string{
		"next version":       enforcementPayload("27.2", "2027-01-01T18:00:00"),
		"supplemental build": `{"TargetOSVersion":"27.1","TargetBuildVersion":"25B100","TargetLocalDateTime":"2026-12-10T18:00:00"}`,
	} {
		proposed := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort."+strings.ReplaceAll(name, " ", "-"), payload)
		p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{updateProposal(proposed, "server")}})
		if err != nil || !p.Publishable || p.Counts.Included != 1 || p.Counts.Conflicting != 0 {
			t.Fatalf("%s beside a native enforcement must publish: %+v %v", name, p, err)
		}
	}
	same := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.same", enforcementPayload("27.1.0", "2026-11-01T18:00:00"))
	p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{updateProposal(same, "server")}})
	if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("same-target enforcement beside a native one must be held: %+v %v", p, err)
	}
	// Two cohort enforcements on one device: different targets publish together,
	// the same target is held.
	base := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.pair-base", enforcementPayload("27.3", "2027-03-01T18:00:00"))
	build := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.pair-build", `{"TargetOSVersion":"27.3","TargetBuildVersion":"25D100","TargetLocalDateTime":"2027-03-05T18:00:00"}`)
	twin := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.pair-twin", enforcementPayload("27.3", "2027-02-01T18:00:00"))
	p, err = s.Preview(t.Context(), o, Request{Workloads: []Proposal{updateProposal(base, "server"), updateProposal(build, "server")}})
	if err != nil || !p.Publishable || p.Counts.Included != 2 {
		t.Fatalf("base and supplemental cohort enforcements must publish together: %+v %v", p, err)
	}
	p, err = s.Preview(t.Context(), o, Request{Workloads: []Proposal{updateProposal(base, "server"), updateProposal(twin, "server")}})
	if err != nil || p.Publishable || p.Counts.Conflicting != 2 {
		t.Fatalf("two same-target cohort enforcements must be held: %+v %v", p, err)
	}
}

func TestUnparseableUpdatePolicyFailsClosedAgainstARetainedEnforcement(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	request := Request{Workloads: []Proposal{updateProposal(source, "server")}}
	acceptRegression(t, s, o, request, "")

	for name, payload := range map[string]string{
		"suffixed version": `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-15T18:00:00"}`,
		"offset deadline":  `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-15T18:00:00Z"}`,
		"missing deadline": `{"TargetOSVersion":"27.1"}`,
	} {
		reviseUpdateDeclaration(t, s.pool, source, payload)
		p, err := s.Preview(t.Context(), o, request)
		if err != nil {
			t.Fatal(err)
		}
		if p.Publishable || p.Counts.Conflicting != 1 {
			t.Fatalf("%s: an unverifiable edit must be held: %+v", name, p)
		}
		if _, ok := previewReasons(t, s, p.ID, o)["update-deadline-unverifiable"]; !ok {
			t.Fatalf("%s: distinct unverifiable reason missing", name)
		}
	}
}

func TestUnparseableRetainedEnforcementHoldsAnyChangeButNotANoOp(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-01T18:00:00"}`)
	request := Request{Workloads: []Proposal{updateProposal(source, "server")}}
	first, err := s.Preview(t.Context(), o, request)
	if err != nil || !first.Publishable {
		t.Fatalf("a first publication has nothing to compare against: %+v %v", first, err)
	}
	acceptRegression(t, s, o, request, "")
	p, err := s.Preview(t.Context(), o, request)
	if err != nil || !p.Publishable {
		t.Fatalf("an unchanged republication must not be wedged: %+v %v", p, err)
	}
	reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.1", "2026-11-01T18:00:00"))
	p, err = s.Preview(t.Context(), o, request)
	if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("a change against an unreadable retained deadline must be held: %+v %v", p, err)
	}
	if _, ok := previewReasons(t, s, p.ID, o)["update-deadline-unverifiable"]; !ok {
		t.Fatal("distinct unverifiable reason missing")
	}
}

func TestUpdatePreviewReportsTheEffectiveRevisionNotTheDesiredHead(t *testing.T) {
	t.Parallel()
	s, _, o, _, server := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	request := Request{Workloads: []Proposal{updateProposal(source, "server")}}
	acceptRegression(t, s, o, request, "")
	reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.1", "2026-12-15T18:00:00"))
	held, err := s.Preview(t.Context(), o, request)
	if err != nil || held.Publishable {
		t.Fatalf("setup: extension must be held: %+v %v", held, err)
	}
	if _, err = s.Publish(t.Context(), o, held.ID, "Accept the safe part; keep the prior deadline."); err != nil {
		t.Fatal(err)
	}
	view, err := s.UpdatePreview(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Devices) != 1 || view.Devices[0].ID != server.String() {
		t.Fatalf("devices: %+v", view.Devices)
	}
	device := view.Devices[0]
	if device.Deadline == nil || device.Deadline.LocalDateTime != "2026-12-01T18:00:00" {
		t.Fatalf("the device is still on the prior deadline, not the newer head: %+v", device.Deadline)
	}
	if got := view.Roles[1]; got.Role != "server" || len(got.Deadlines) != 1 || got.Deadlines[0] != "2026-12-01T18:00:00" {
		t.Fatalf("role summary follows the head, not what is in effect: %+v", got)
	}
	var onOld, onHead int
	for _, policy := range view.Policies {
		if policy.Enforcement == nil {
			continue
		}
		switch policy.Enforcement.TargetLocalDateTime {
		case "2026-12-01T18:00:00":
			onOld += policy.DeviceCount
		case "2026-12-15T18:00:00":
			onHead += policy.DeviceCount
		}
	}
	if onOld != 1 || onHead != 0 {
		t.Fatalf("policy device counts must follow the revision in effect: old=%d head=%d policies=%+v", onOld, onHead, view.Policies)
	}
}

func TestUpdatePreviewRefusesSessionsWithoutCurrentOperationsRead(t *testing.T) {
	t.Parallel()
	s, h, o, _, _ := publicationFixture(t)
	// Every role holds operations.read, so the refusals that remain are scope and
	// session state: a recovery-scope session and a revoked one.
	recovery := o
	recovery.Scope = authz.SessionScope("recovery")
	if _, err := s.UpdatePreview(t.Context(), recovery); !errors.Is(err, ErrForbidden) {
		t.Fatalf("recovery scope: %v", err)
	}
	auditor := cohortSession(t, h, "auditor")
	if _, err := s.UpdatePreview(t.Context(), auditor); err != nil {
		t.Fatalf("an auditor holds operations.read: %v", err)
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, auditor.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdatePreview(t.Context(), auditor); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked session: %v", err)
	}
}

func buildPayload(version, build, deadline string) string {
	return `{"TargetOSVersion":"` + version + `","TargetBuildVersion":"` + build + `","TargetLocalDateTime":"` + deadline + `"}`
}

// A replacement (workload revision, or a swap that withdraws the
// prior grant) is compared by OS version only, so adding or changing a build
// cannot launder a later deadline. Enforcements that stay live side by side are
// governed by the per-target exclusive resource instead.
func TestCohortBuildChangeCannotLaunderADeadlineExtension(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	retained := updateProposal(source, "server")
	acceptRegression(t, s, o, Request{Workloads: []Proposal{retained}}, "")

	for name, payload := range map[string]string{
		"build added":        buildPayload("27.1", "25B100", "2026-12-20T18:00:00"),
		"equivalent version": buildPayload("27.1.0", "25B100", "2026-12-20T18:00:00"),
	} {
		reviseUpdateDeclaration(t, s.pool, source, payload)
		p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{retained}})
		if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
			t.Fatalf("workload edit, %s, later deadline must be held: %+v %v", name, p, err)
		}
		if _, ok := previewReasons(t, s, p.ID, o)["update-deadline-extended"]; !ok {
			t.Fatalf("workload edit, %s: extension reason missing", name)
		}
	}
	reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.1", "2026-11-30T18:00:00"))

	withdrawn := retained
	withdrawn.Roles = []string{"laptop"}
	swap := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.swap", buildPayload("27.1", "25B100", "2026-12-20T18:00:00"))
	p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{withdrawn, updateProposal(swap, "server")}})
	if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("swap to a later build-specific enforcement must be held: %+v %v", p, err)
	}
	if _, ok := previewReasons(t, s, p.ID, o)["update-deadline-extended"]; !ok {
		t.Fatal("swap extension reason missing")
	}

	// The prior stays live beside a supplemental: not a replacement, allowed.
	p, err = s.Preview(t.Context(), o, Request{Workloads: []Proposal{retained, updateProposal(swap, "server")}})
	if err != nil || !p.Publishable || p.Counts.Conflicting != 0 {
		t.Fatalf("supplemental beside a live base must publish: %+v %v", p, err)
	}
}

// m3: an unreadable legacy enforcement on the device is named as such, not as
// a same-target duplicate.
func TestUnreadableLegacyEnforcementRefusalIsDistinct(t *testing.T) {
	t.Parallel()
	s, h, _, _, enrolment := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	legacy := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.legacy.update", `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-01T18:00:00"}`)
	if err := engine.Assign(t.Context(), legacy, enrolment); err != nil {
		t.Fatal(err)
	}
	other := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.next.update", enforcementPayload("27.2", "2027-01-01T18:00:00"))
	err := engine.Assign(t.Context(), other, enrolment)
	if !errors.Is(err, declarative.ErrUnreadableUpdateEnforcement) || errors.Is(err, declarative.ErrSecondUpdateEnforcement) {
		t.Fatalf("refusal beside an unreadable enforcement: %v", err)
	}
}

// Retargeting the prior workload in the same proposal replaces its OS version
// on the device, so a new workload for that old version is compared with it.
func TestCohortRetargetedPriorStillBoundsANewWorkloadForItsVersion(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.update", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	retained := updateProposal(source, "server")
	acceptRegression(t, s, o, Request{Workloads: []Proposal{retained}}, "")
	reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.2", "2027-01-10T18:00:00"))

	later := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.later", enforcementPayload("27.1", "2026-12-20T18:00:00"))
	p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{retained, updateProposal(later, "server")}})
	if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("a later deadline for the retargeted-away version must be held: %+v %v", p, err)
	}
	if _, ok := previewReasons(t, s, p.ID, o)["update-deadline-extended"]; !ok {
		t.Fatal("extension reason missing")
	}
	sooner := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.sooner", enforcementPayload("27.1", "2026-11-20T18:00:00"))
	p, err = s.Preview(t.Context(), o, Request{Workloads: []Proposal{retained, updateProposal(sooner, "server")}})
	if err != nil || !p.Publishable {
		t.Fatalf("an earlier deadline for that version is allowed: %+v %v", p, err)
	}
}

// An unchanged companion is not itself held, but removing its earlier pair
// now requires an exact acknowledgement of the device's later effective date.
func TestCohortUnchangedCompanionRequiresAcknowledgementWhenEarlierPairRemoved(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	base := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.base", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	build := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.build", buildPayload("27.1", "25B100", "2026-12-20T18:00:00"))
	a, b := updateProposal(base, "server"), updateProposal(build, "server")
	acceptRegression(t, s, o, Request{Workloads: []Proposal{a, b}}, "")

	withdrawn := a
	withdrawn.Roles = []string{"laptop"}
	p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{withdrawn, b}})
	if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("withdrawing the earlier base requires acknowledgement: %+v %v", p, err)
	}
	reviseUpdateDeclaration(t, s.pool, base, enforcementPayload("27.2", "2027-01-10T18:00:00"))
	p, err = s.Preview(t.Context(), o, Request{Workloads: []Proposal{a, b}})
	if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("retargeting the earlier base requires acknowledgement: %+v %v", p, err)
	}
}

// The refusal names the unreadable side: here the declaration being assigned.
func TestUnreadableAssignedEnforcementRefusalNamesTheAssignedSide(t *testing.T) {
	t.Parallel()
	s, h, _, _, enrolment := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	readable := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.readable.update", enforcementPayload("27.2", "2027-01-01T18:00:00"))
	if err := engine.Assign(t.Context(), readable, enrolment); err != nil {
		t.Fatal(err)
	}
	legacy := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.legacy.update", `{"TargetOSVersion":"27.1 (a)","TargetLocalDateTime":"2026-12-01T18:00:00"}`)
	err := engine.Assign(t.Context(), legacy, enrolment)
	if !errors.Is(err, declarative.ErrUnreadableAssignedEnforcement) || errors.Is(err, declarative.ErrUnreadableUpdateEnforcement) {
		t.Fatalf("refusal for an unreadable assigned enforcement: %v", err)
	}
}

// A revised workload retargeted onto the version a withdrawn prior enforced
// takes over that prior's deadline too.
func TestCohortRetargetOntoAWithdrawnPriorsVersionIsBoundedByIt(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	first := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.first", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	second := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.cohort.second", enforcementPayload("27.2", "2027-01-01T18:00:00"))
	a, b := updateProposal(first, "server"), updateProposal(second, "server")
	acceptRegression(t, s, o, Request{Workloads: []Proposal{a, b}}, "")

	withdrawn := b
	withdrawn.Roles = []string{"laptop"}
	reviseUpdateDeclaration(t, s.pool, first, enforcementPayload("27.2", "2027-01-20T18:00:00"))
	p, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{a, withdrawn}})
	if err != nil || p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("retarget onto a withdrawn prior's version with a later deadline must be held: %+v %v", p, err)
	}
	if _, ok := previewReasons(t, s, p.ID, o)["update-deadline-extended"]; !ok {
		t.Fatal("extension reason missing")
	}
	reviseUpdateDeclaration(t, s.pool, first, enforcementPayload("27.2", "2026-12-20T18:00:00"))
	p, err = s.Preview(t.Context(), o, Request{Workloads: []Proposal{a, withdrawn}})
	if err != nil || !p.Publishable {
		t.Fatalf("an earlier deadline for that version is allowed: %+v %v", p, err)
	}
}
