package notification

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The scheduled FileVault rotation alarm (BMC-0385) reaches subscribers
// through the existing audit bridge and catalogue under one name, renders
// through a served template, and its facts are the enrolment, the condition
// and the interval read from the closed audit fact.
func TestFileVaultRotationAlarmIsBridgedCataloguedAndRendered(t *testing.T) {
	t.Parallel()
	event, ok := notificationEventForAudit("mdm.filevault.rotation-alarm", "")
	if !ok || event != MDMFileVaultRotationAlarm || !KnownEvent(event) {
		t.Fatalf("bridge=%q ok=%v known=%v", event, ok, KnownEvent(event))
	}
	for _, other := range []string{"mdm.filevault.rotation-scheduled", "mdm.filevault.rotation-schedule-set", "mdm.filevault.rotation-requested", "mdm.filevault.rotation-failed"} {
		if _, ok := notificationEventForAudit(other, ""); ok {
			t.Fatalf("%s unexpectedly notifies", other)
		}
	}
	// A device refusal is independently notified; other terminal classes are
	// deliberately not widened into new escrow or scheduled-alarm semantics.
	if event, ok := notificationEventForAudit("mdm.filevault.rotation-failed", "command_failed"); !ok || event != MDMFileVaultRotationFailed {
		t.Fatal("device refusal does not bridge to its notification")
	}
	for _, failure := range []string{"expired", "enrolment_changed", "unknown_outcome", "result_rejected", "unrecognised"} {
		if _, ok := notificationEventForAudit("mdm.filevault.rotation-failed", failure); ok {
			t.Fatalf("non-refusal class %s unexpectedly notifies", failure)
		}
	}
	presentation, ok := notificationEmailPresentations[MDMFileVaultRotationAlarm]
	if !ok {
		t.Fatal("rotation alarm has no email presentation")
	}
	data := emailtmpl.NotificationEventData{
		Common:      emailtmpl.Common{Preheader: presentation.Summary, Eyebrow: "Notification", Title: presentation.Title, PublicOrigin: "https://control.example.test"},
		StatusLabel: presentation.StatusLabel, Summary: presentation.Summary,
		Facts: []emailtmpl.Fact{{Label: "MDM enrolment", Value: "55555555-5555-4555-8555-555555555555"}},
		Link:  "https://control.example.test/notifications", LinkLabel: presentation.LinkLabel, SafetyNote: "No state was changed by this notification.",
	}
	if htmlBody, textBody, err := emailtmpl.Render(presentation.Template, data); err != nil || htmlBody == "" || textBody == "" {
		t.Fatalf("rotation alarm template %q does not render: %v", presentation.Template, err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	pool := harness.ApplicationPool()
	var catalogued bool
	if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_event_catalogue WHERE event_type='mdm.filevault.rotation-alarm')`).Scan(&catalogued); err != nil || !catalogued {
		t.Fatalf("catalogue row present=%v err=%v", catalogued, err)
	}
	enrolment := uuid.New()
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	for reason, condition := range map[string]string{"missed": "Scheduled rotation overdue", "failed": "Scheduled rotation failed"} {
		var record uuid.UUID
		if err = pool.QueryRow(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-alarm',$1,clock_timestamp(),jsonb_build_object('schemaVersion',1,'reason',$2::text,'enrolmentId',$3::text,'intervalMonths',$4::int)) RETURNING id`, uuid.New(), reason, enrolment.String(), map[string]int{"missed": 6, "failed": 1}[reason]).Scan(&record); err != nil {
			t.Fatal(err)
		}
		_, rendered, err := dispatcher.notificationMessageData(ctx, MDMFileVaultRotationAlarm, record)
		if err != nil {
			t.Fatalf("render %s: %v", reason, err)
		}
		var facts []string
		for _, fact := range rendered.Facts {
			facts = append(facts, fact.Label+"="+fact.Value)
		}
		joined := strings.Join(facts, ";")
		for _, want := range []string{"MDM enrolment=" + enrolment.String(), "Condition=" + condition, "Rotation interval=" + map[string]string{"missed": "6 months", "failed": "1 month"}[reason]} {
			if !strings.Contains(joined, want) {
				t.Fatalf("%s facts %s, want %s", reason, joined, want)
			}
		}
	}
	// The closed fact refuses anything but its four keys and two reasons.
	for _, refused := range []string{
		`{"schemaVersion":1,"reason":"late","enrolmentId":"` + enrolment.String() + `","intervalMonths":6}`,
		`{"schemaVersion":1,"reason":"missed","enrolmentId":"` + enrolment.String() + `","intervalMonths":6,"prk":"x"}`,
		`{"schemaVersion":1,"reason":"missed","enrolmentId":"` + enrolment.String() + `","intervalMonths":0}`,
	} {
		if _, err = pool.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-alarm',$1,clock_timestamp(),$2::jsonb)`, uuid.New(), refused); err == nil {
			t.Fatalf("audit admitted %s", refused)
		}
	}
	if _, err = pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-alarm',$1,$2,clock_timestamp(),$3::jsonb)`, uuid.New(), uuid.New(), `{"schemaVersion":1,"reason":"missed","enrolmentId":"`+enrolment.String()+`","intervalMonths":6}`); err == nil {
		t.Fatal("audit admitted a user-actor alarm")
	}
}
