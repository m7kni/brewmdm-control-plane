package nestedkeyreportcmd

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const softwareUpdateSettings = "com.apple.configuration.softwareupdate.settings"

type fixture struct {
	ctx     context.Context
	harness *testdb.Harness
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	return fixture{ctx: ctx, harness: harness}
}

// enrolment seeds one device enrolment. A legacy device has no platform, so its
// validation target has no operating system and cannot be checked.
func (f fixture) enrolment(t *testing.T, channel string, legacy bool) uuid.UUID {
	t.Helper()
	insert := `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation) VALUES ($1, 'macOS', '26.0','macos','Mac',gen_random_uuid())`
	if legacy {
		insert = `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, authentication_generation) VALUES ($1, 'macOS', '26.0',gen_random_uuid())`
	}
	if _, err := f.harness.MigrationPool().Exec(f.ctx, insert, channel); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err := f.harness.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $2, 'device', 'com.example.test', 'push-magic', 'aa', true, 1, true)`, id, channel); err != nil {
		t.Fatal(err)
	}
	return id
}

// assigned stores a declaration without validation, as an older release would
// have, and assigns it to the enrolment.
func (f fixture) assigned(t *testing.T, enrolment uuid.UUID, identifier, payload string) uuid.UUID {
	t.Helper()
	declaration, revision := uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.harness.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier) VALUES ($1, 'configuration', $2, $3)`, declaration, softwareUpdateSettings, identifier)
	exec(`INSERT INTO mdm_declaration_revisions (id, declaration_id, payload, payload_digest, server_token) VALUES ($1, $2, $3::jsonb, decode(repeat('00', 32), 'hex'), '')`, revision, declaration, payload)
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declaration, enrolment)
	return declaration
}

func TestRunPrintsOneLinePerRefusedDeclarationWithoutPayloadValues(t *testing.T) {
	f := newFixture(t)
	enrolment := f.enrolment(t, "report-mac", false)
	// 7391 is a payload value that must never reach the report.
	stale := f.assigned(t, enrolment, "com.example.report.stale", `{"Notifications":true,"Deferrals":{"CombinedPeriodInDays":7391}}`)
	f.assigned(t, enrolment, "com.example.report.valid", `{"Deferrals":{"MajorPeriodInDays":7391}}`)

	var out bytes.Buffer
	if err := Run(f.ctx, f.harness.ApplicationPool(), &out); err != nil {
		t.Fatalf("Run() error = %v, want nil when there are findings", err)
	}
	want := fmt.Sprintf("refused declaration=%s enrolment=%s identifier=%q key=%q\n", stale, enrolment, "com.example.report.stale", "Deferrals.CombinedPeriodInDays")
	if out.String() != want {
		t.Fatalf("report =\n%q\nwant\n%q", out.String(), want)
	}
	if strings.Contains(out.String(), "7391") {
		t.Fatalf("report leaked a payload value: %q", out.String())
	}
}

func TestRunPrintsNothingAndSucceedsWithoutFindings(t *testing.T) {
	f := newFixture(t)
	f.assigned(t, f.enrolment(t, "report-clean", false), "com.example.report.clean", `{"Deferrals":{"MajorPeriodInDays":3}}`)
	var out bytes.Buffer
	if err := Run(f.ctx, f.harness.ApplicationPool(), &out); err != nil || out.Len() != 0 {
		t.Fatalf("Run() = %q, %v, want empty output and no error", out.String(), err)
	}
}

func TestRunReportsAnUnreadableEnrolmentAndKeepsEveryOtherFinding(t *testing.T) {
	f := newFixture(t)
	readable := f.enrolment(t, "report-readable", false)
	legacy := f.enrolment(t, "report-legacy", true)
	stale := f.assigned(t, readable, "com.example.report.b-stale", `{"Deferrals":{"CombinedPeriodInDays":1}}`)
	hidden := f.assigned(t, legacy, "com.example.report.a-legacy", `{"Deferrals":{"CombinedPeriodInDays":1}}`)

	var out bytes.Buffer
	if err := Run(f.ctx, f.harness.ApplicationPool(), &out); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("refused declaration=%s enrolment=%s identifier=%q key=%q\n", stale, readable, "com.example.report.b-stale", "Deferrals.CombinedPeriodInDays") +
		fmt.Sprintf("unreadable declaration=%s enrolment=%s identifier=%q reason=%q\n", hidden, legacy, "com.example.report.a-legacy", "validation target is unreadable")
	if out.String() != want {
		t.Fatalf("report =\n%q\nwant\n%q", out.String(), want)
	}
}

func TestRunPayloadsPrintsOneLinePerInvalidStoredPayloadWithoutValues(t *testing.T) {
	f := newFixture(t)
	enrolment := f.enrolment(t, "payload-mac", false)
	// 7391 is a payload value that must never reach the report.
	invalid := f.assigned(t, enrolment, "com.example.report.invalid", `{"Deferrals":{"MajorPeriodInDays":7391}}`)
	f.assigned(t, enrolment, "com.example.report.valid", `{"Deferrals":{"MajorPeriodInDays":3}}`)
	// An enrolment that cannot be judged is the nested-key report's to list.
	f.assigned(t, f.enrolment(t, "payload-legacy", true), "com.example.report.legacy", `{"Deferrals":{"MajorPeriodInDays":7391}}`)

	var out bytes.Buffer
	if err := RunPayloads(f.ctx, f.harness.ApplicationPool(), &out); err != nil {
		t.Fatalf("RunPayloads() error = %v, want nil when there are findings", err)
	}
	want := fmt.Sprintf("invalid declaration=%s enrolment=%s identifier=%q key=%q reason=%q\n", invalid, enrolment, "com.example.report.invalid", "Deferrals.MajorPeriodInDays", "payload-value-refused")
	if out.String() != want {
		t.Fatalf("report =\n%q\nwant\n%q", out.String(), want)
	}
	if err := RunPayloads(f.ctx, nil, &out); err == nil {
		t.Fatal("RunPayloads() without a database succeeded")
	}
}
