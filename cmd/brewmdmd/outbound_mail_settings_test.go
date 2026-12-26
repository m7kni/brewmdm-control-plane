package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/delivery"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

func TestOutboundMailSettingsRestartCutsOverActualNotificationDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	const firstCredential = "fixture-first-credential"
	const nextCredential = "fixture-replacement-credential"
	const smtpCredential = "fixture-relay-credential" // #nosec G101 -- synthetic fixture material.
	const smtpSender = "relay-sender@example.test"
	const testRecipient = "test-recipient@example.test"
	const refusedRecipient = "refused@example.test"
	const sinkRecipient = "sink-recipient@example.test"
	const uncertainRecipient = "uncertain-recipient@example.test"
	type sentMail struct{ authorization, from, to string }
	var mu sync.Mutex
	var sends, reportSends []sentMail
	var uncertainTo string
	var uncertainCalls int
	var substituteSinkReceipt bool
	armUncertainSend := func(to string) {
		mu.Lock()
		defer mu.Unlock()
		uncertainTo, uncertainCalls = to, 0
	}
	checkUncertainSend := func(flow string, failed bool) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		uncertainTo = ""
		if !failed || uncertainCalls != 1 {
			t.Errorf("%s: failed=%t, provider calls=%d; want a failed test after one call", flow, failed, uncertainCalls)
		}
	}
	// The existing sign-in supplies a synthetic, selectable report contact.
	idp.claims[oidcOnlySubject]["email"] = oidcOnlyContact
	idp.claims[oidcOnlySubject]["email_verified"] = true
	original := http.DefaultTransport
	http.DefaultTransport = catalogueTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Scheme+"://"+request.URL.Host == idp.server.URL {
			return idp.server.Client().Transport.RoundTrip(request)
		}
		if request.URL.Host != "api.cloudflare.com" {
			return nil, io.ErrUnexpectedEOF
		}
		defer func() { _ = request.Body.Close() }()
		var mail struct {
			From struct{ Address string }
			To   []string
		}
		if err := json.NewDecoder(request.Body).Decode(&mail); err != nil || len(mail.To) != 1 || request.Method != http.MethodPost {
			return nil, io.ErrUnexpectedEOF
		}
		const otherRecipientReceipt = `{"success":true,"errors":[],"messages":[],"result":{"queued":["other@example.test"]}}`
		status, result := http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":{"queued":["`+mail.To[0]+`"]}}`
		mu.Lock()
		observed := sentMail{request.Header.Get("Authorization"), mail.From.Address, mail.To[0]}
		switch mail.To[0] {
		case uncertainTo:
			uncertainCalls++
			// The provider might have accepted the first attempt. It would
			// explicitly accept the recipient again if the test were replayed.
			if uncertainCalls == 1 {
				status, result = http.StatusInternalServerError, `{"success":false,"errors":[],"messages":[]}`
			}
		case oidcOnlyContact:
			reportSends = append(reportSends, observed)
		default:
			sends = append(sends, observed)
			if mail.To[0] == sinkRecipient && substituteSinkReceipt {
				result = otherRecipientReceipt
			}
		}
		mu.Unlock()
		switch mail.To[0] {
		case "refused@example.test":
			status, result = http.StatusBadRequest, `{"success":false,"errors":[],"messages":[]}`
		case "unmatched@example.test":
			result = otherRecipientReceipt
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(result))}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = original })
	newSender, checkSMTP := fixtureOutboundSMTP(t, smtpSender, "Reports", smtpCredential, []outboundSMTPDelivery{
		{recipient: refusedRecipient, refused: true}, {recipient: testRecipient}, {recipient: oidcOnlyContact}, {recipient: sinkRecipient},
	})
	environment := servingEnvironment(idp.server.URL)
	startConsole := func() *firstOwnerConsole {
		return startFirstOwnerConsoleWithMailSender(ctx, t, harness.ApplicationPool().Config().Copy(), idp, environment, newSender)
	}
	console := startConsole()
	owner := console.signIn(oidcOnlySubject)
	const route = "/api/v1/settings/outbound-mail"
	read := func(console *firstOwnerConsole, method, path, body string, wantStatus int) runtimesettings.OutboundMailView {
		t.Helper()
		r := console.browserRequest(owner, method, path, body)
		if r.Code != wantStatus {
			t.Fatalf("%s %s: HTTP %d, want %d", method, path, r.Code, wantStatus)
		}
		for _, private := range []string{firstCredential, nextCredential, smtpCredential, testRecipient, sinkRecipient, uncertainRecipient, `"credential"`, `"Ciphertext"`} {
			if strings.Contains(r.Body.String(), private) {
				t.Fatal("outbound mail response disclosed private material")
			}
		}
		var view runtimesettings.OutboundMailView
		if wantStatus == http.StatusOK && json.Unmarshal(r.Body.Bytes(), &view) != nil {
			t.Fatal("outbound mail did not return a connection view")
		}
		return view
	}
	if view := read(console, http.MethodGet, route, "", http.StatusOK); view.State != "unconfigured" || view.Revision != 0 || view.RestartPending {
		t.Fatal("fresh instance has unexpected mail settings")
	}
	const first = `{"expectedRevision":0,"connection":{"transport":"cloudflare-api","fromAddress":"first-sender@example.test","fromName":"Reports","accountId":"0123456789abcdef","credential":"` + firstCredential + `"}}`
	if r := console.browserRequest(consoleAccount{}, http.MethodPut, route, first); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorised mail change HTTP %d", r.Code)
	}
	read(console, http.MethodPut, route, first, http.StatusForbidden)
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if saved := read(console, http.MethodPut, route, first, http.StatusOK); saved.Revision != 1 || saved.State != "not-tested" || !saved.RestartPending {
		t.Fatal("first save did not show the pending connection")
	}
	if view := read(console, http.MethodPost, route+"/test", `{"expectedRevision":1,"recipient":"refused@example.test"}`, http.StatusOK); view.State != "failed" {
		t.Fatal("provider refusal was not reflected in connection status")
	}
	if view := read(console, http.MethodGet, route, "", http.StatusOK); view.State != "failed" {
		t.Fatal("failed test state was not saved")
	}
	if view := read(console, http.MethodPost, route+"/test", `{"expectedRevision":1,"recipient":"unmatched@example.test"}`, http.StatusOK); view.State != "failed" {
		t.Fatal("acceptance of a different address was reported as a successful connection test")
	}
	armUncertainSend(uncertainRecipient)
	uncertainView := read(console, http.MethodPost, route+"/test", `{"expectedRevision":1,"recipient":"`+uncertainRecipient+`"}`, http.StatusOK)
	checkUncertainSend("outbound email test", uncertainView.State == "failed")
	if view := read(console, http.MethodPost, route+"/test", `{"expectedRevision":1,"recipient":"`+testRecipient+`"}`, http.StatusOK); view.State != "usable" {
		t.Fatal("provider acceptance was not reflected in connection status")
	}
	var stored string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT value::text FROM runtime_settings WHERE key='mail.connection'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, firstCredential) || strings.Contains(stored, testRecipient) || strings.Contains(stored, "first-sender@example.test") {
		t.Fatal("mail settings persisted plaintext")
	}
	console.stop()
	console = startConsole()
	if view := read(console, http.MethodGet, route, "", http.StatusOK); view.Revision != 1 || view.State != "usable" || view.RestartPending {
		t.Fatal("restart did not adopt the saved connection")
	}

	pool := harness.ApplicationPool()
	var user uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT user_id FROM access_assignments WHERE role='owner'`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sink, subscription, revision := uuid.New(), uuid.New(), uuid.New()
	sealed, err := console.waveFour.endpointSecretCipher.Seal(ctx, revision.String(), []byte(sinkRecipient))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at) VALUES($1,'email',$2,$3,$4,$5,$6,$7,$8,clock_timestamp())`, sink, revision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, user); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, subscription, sink, user); err != nil {
		t.Fatal(err)
	}
	newDispatcher := func(console *firstOwnerConsole) *notification.Dispatcher {
		t.Helper()
		dispatcher, err := notification.NewDispatcher(pool, console.waveFour.endpointSecretCipher, notification.WebhookLimits{MaximumBodyBytes: 64 << 10, Timeout: time.Second}, console.waveFour.emailSender, console.waveFour.emailConfig.From, firstOwnerOrigin)
		if err != nil {
			t.Fatal(err)
		}
		return dispatcher
	}
	armUncertainSend(sinkRecipient)
	checkUncertainSend("notification destination test", newDispatcher(console).TestSink(ctx, sink) != nil)
	drain := func(console *firstOwnerConsole, service *notification.Service) {
		t.Helper()
		dispatcher := newDispatcher(console)
		wakeup, err := outbox.NewPostgresAuditWakeupSink(pool)
		if err != nil {
			t.Fatal(err)
		}
		bridge, err := notification.NewAuditBridgeDispatcher(pool, wakeup, service)
		if err != nil {
			t.Fatal(err)
		}
		composite, err := delivery.NewCompositeDispatcher(bridge, console.waveFour.reportDelivery, dispatcher)
		if err != nil {
			t.Fatal(err)
		}
		worker, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Millisecond}, composite, outboxLogTelemetry{logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			t.Fatal(err)
		}
		for range 100 {
			processed, err := worker.ProcessOne(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !processed {
				break
			}
		}
	}
	deliver := func(console *firstOwnerConsole, wantDelivered bool) uuid.UUID {
		t.Helper()
		record := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'operation.target.terminal',$2,clock_timestamp(),jsonb_build_object('operationId',$3::text,'targetState','failed','terminalDisposition','policy-changed'))`, record, uuid.New(), uuid.New()); err != nil {
			t.Fatal(err)
		}
		service, err := notification.NewService(pool, console.waveFour.endpointSecretCipher)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Publish(ctx, notification.OperationFailed, record.String()); err != nil {
			t.Fatal(err)
		}
		drain(console, service)
		var delivered, failed bool
		if err := pool.QueryRow(ctx, `SELECT delivered_at IS NOT NULL, failed_at IS NOT NULL FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2`, subscription, record).Scan(&delivered, &failed); err != nil {
			t.Fatal("read notification delivery status", err)
		}
		if delivered != wantDelivered || failed == wantDelivered {
			t.Fatalf("notification history: delivered=%t failed=%t, want delivered=%t failed=%t", delivered, failed, wantDelivered, !wantDelivered)
		}
		if !wantDelivered {
			// Keep the observed failures and their jobs, but move their retries
			// beyond the fixture so a slow restart cannot mix old and new sends.
			tag, err := pool.Exec(ctx, `UPDATE outbox_events SET available_at=clock_timestamp() + interval '1 hour'
WHERE topic='notification.delivery-requested' AND payload->>'subscriptionId'=$1 AND payload->>'eventRecordId'=$2
  AND attempts > 0 AND delivered_at IS NULL AND dead_lettered_at IS NULL`, subscription.String(), record.String())
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("defer the fixture's pending notification retry: %v", err)
			}
		}
		return record
	}

	limits := report.Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
	schedules := func(console *firstOwnerConsole) *report.ScheduleService {
		t.Helper()
		service, err := report.NewScheduleService(pool, limits, reportEmailAvailability{enabled: console.waveFour.emailConfig.Enabled})
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	var session, contact string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM sessions WHERE user_id=$1 AND scope='general' AND revoked_at IS NULL`, user).Scan(&session); err != nil {
		t.Fatal("fixture Owner has no general session", err)
	}
	if err := pool.QueryRow(ctx, `SELECT id::text FROM user_email_identities WHERE user_id=$1 AND source='oidc' AND state='verified'`, user).Scan(&contact); err != nil {
		t.Fatal("fixture Owner has no selectable report contact", err)
	}
	savedSchedule, err := schedules(console).Create(ctx, user.String(), session, uuid.NewString(), report.ScheduleInput{
		Types: []report.Type{report.CompliancePosture}, RecipientEmailIdentityIDs: []string{contact},
		WindowSeconds: limits.DefaultWindowSeconds, CadenceSeconds: limits.DefaultScheduleCadenceSeconds,
	})
	if err != nil {
		t.Fatal("save report schedule", err)
	}
	// Make three fixture occurrences due without changing the saved identity
	// or cadence. The worker alone advances them, one at a time.
	var firstDue time.Time
	if err := pool.QueryRow(ctx, `UPDATE report_schedules
SET next_due_at=clock_timestamp() - make_interval(secs => 2 * cadence_seconds + 1)
WHERE id=$1::uuid RETURNING next_due_at`, savedSchedule.ID).Scan(&firstDue); err != nil {
		t.Fatal("make the fixture schedule due", err)
	}
	readSchedules := func(console *firstOwnerConsole) report.ScheduleList {
		t.Helper()
		list, err := schedules(console).List(ctx, user.String(), session, report.ScheduleListInput{})
		if err != nil {
			t.Fatal("list report schedules", err)
		}
		return list
	}
	readSavedSchedule := func(console *firstOwnerConsole) report.ScheduleView {
		t.Helper()
		list := readSchedules(console)
		if !list.Available || len(list.Items) != 1 || list.Items[0].ID != savedSchedule.ID ||
			!slices.Equal(list.Items[0].Recipients, []report.ScheduleRecipient{{EmailIdentityID: contact, Delivery: report.DeliveryAvailable}}) {
			t.Fatal("the saved schedule and its recipient identity were not retained")
		}
		return list.Items[0]
	}
	generator, err := report.NewPostgreSQLGenerator(pool, int(reportlimits.ReportV1MaximumRowsPerReport)) // #nosec G115 -- small protocol fixture bound.
	if err != nil {
		t.Fatal(err)
	}
	dueWorker := report.DueWorker{
		Pool: pool, Schedules: report.NewPostgreSQLScheduleStore(pool),
		Generator: generator, Outbox: report.NewPostgreSQLDigestOutboxWriter(),
	}
	deliverReport := func(console *firstOwnerConsole, due time.Time) time.Time {
		t.Helper()
		if prepared, err := observeReportTick(ctx, func(ctx context.Context) (time.Time, error) {
			return databaseTime(ctx, pool)
		}, dueWorker.RunNextDue); err != nil || !prepared {
			t.Fatalf("prepare the saved schedule's due occurrence: prepared=%t, err=%v", prepared, err)
		}
		service, err := notification.NewService(pool, console.waveFour.endpointSecretCipher)
		if err != nil {
			t.Fatal(err)
		}
		drain(console, service)
		current := readSavedSchedule(console)
		if current.LastDigest == nil || !current.LastDigest.DueAt.Equal(due) || current.LastDigest.Sent != 1 ||
			current.LastDigest.Pending != 0 || current.LastDigest.Failed != 0 || current.LastDigest.Suppressed != 0 || !current.NextDueAt.After(due) {
			t.Fatalf("the outbox did not settle the exact due report and advance its saved schedule (transport %s)", console.waveFour.emailConfig.Transport)
		}
		return current.NextDueAt
	}

	nextDue := deliverReport(console, firstDue)
	deliver(console, true)
	const replacement = `{"expectedRevision":1,"connection":{"transport":"cloudflare-api","fromAddress":"next-sender@example.test","fromName":"Reports","accountId":"0123456789abcdef","credential":"` + nextCredential + `"}}`
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if view := read(console, http.MethodPut, route, replacement, http.StatusOK); view.Revision != 2 || !view.RestartPending || view.State != "not-tested" {
		t.Fatal("replacement did not reset status and report a pending restart")
	}
	read(console, http.MethodPut, route, replacement, http.StatusConflict)
	if !readSavedSchedule(console).NextDueAt.Equal(nextDue) {
		t.Fatal("saving replacement mail changed the next report occurrence")
	}
	deliver(console, true)
	console.stop()
	console = startConsole()
	if view := read(console, http.MethodGet, route, "", http.StatusOK); view.Revision != 2 || view.RestartPending || view.FromAddress != "next-sender@example.test" {
		t.Fatal("restart did not activate the replacement connection")
	}
	lastDelivered := deliver(console, true)
	if !readSavedSchedule(console).NextDueAt.Equal(nextDue) {
		t.Fatal("restarting with replacement mail changed the next report occurrence")
	}
	secondDue := nextDue
	nextDue = deliverReport(console, secondDue)
	// The worker gets an HTTP success, but the receipt names a different
	// recipient. Keep the existing subscription and record a failed attempt.
	mu.Lock()
	substituteSinkReceipt = true
	mu.Unlock()
	deliver(console, false)
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if view := read(console, http.MethodPut, route, `{"expectedRevision":2,"connection":null}`, http.StatusOK); view.State != "unconfigured" || !view.RestartPending {
		t.Fatal("disconnect did not save a pending removal")
	}
	console.stop()
	console = startConsole()
	if view := read(console, http.MethodGet, route, "", http.StatusOK); view.State != "unconfigured" || view.RestartPending {
		t.Fatal("restart did not activate the mail disconnect")
	}
	if list := readSchedules(console); list.Available || list.Reason != "No outbound email connection is active. Configure one in Settings > Features and restart the server." {
		t.Fatal("disconnected report schedules did not explain how to restore mail")
	}
	// The worker cannot send with no active provider, but the same
	// subscription still records the failure and retains earlier deliveries.
	deliver(console, false)
	var retainedDelivery bool
	if err := pool.QueryRow(ctx, `SELECT delivered_at IS NOT NULL AND failed_at IS NULL FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2`, subscription, lastDelivered).Scan(&retainedDelivery); err != nil || !retainedDelivery {
		t.Fatalf("disconnect did not retain the prior notification delivery: %v", err)
	}
	var retainedDue time.Time
	if err := pool.QueryRow(ctx, `SELECT next_due_at FROM report_schedules WHERE id=$1 AND deleted_at IS NULL`, savedSchedule.ID).Scan(&retainedDue); err != nil || !retainedDue.Equal(nextDue) {
		t.Fatalf("disconnect did not retain the same schedule and next occurrence: %v", err)
	}
	var retainedReportTimes []time.Time
	if err := pool.QueryRow(ctx, `SELECT array_agg(due_at ORDER BY due_at) FROM report_digests d
JOIN report_digest_recipients r ON r.report_digest_id=d.id
WHERE d.schedule_id=$1 AND r.email_identity_id=$2 AND r.state='sent'`, savedSchedule.ID, contact).Scan(&retainedReportTimes); err != nil {
		t.Fatal("read retained report delivery history", err)
	}
	if !slices.EqualFunc(retainedReportTimes, []time.Time{firstDue, secondDue}, time.Time.Equal) {
		t.Fatal("disconnect did not retain both report deliveries on the same schedule and contact")
	}

	// Reconnect over SMTP. Test delivery uses the saved connection even while
	// workers are still disconnected. The restart must put both workers on
	// the relay for the original subscription and the next saved occurrence.
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	const smtpInput = `"transport":"smtp","fromAddress":"` + smtpSender + `","fromName":"Reports","credential":"` + smtpCredential + `"`
	read(console, http.MethodPut, route, `{"expectedRevision":3,"connection":{`+smtpInput+`,"host":"other.example.test"}}`, http.StatusBadRequest)
	read(console, http.MethodPut, route, `{"expectedRevision":3,"connection":{`+smtpInput+`,"accountId":"0123456789abcdef"}}`, http.StatusBadRequest)
	if view := read(console, http.MethodPut, route, `{"expectedRevision":3,"connection":{`+smtpInput+`}}`, http.StatusOK); view.Revision != 4 || view.Transport != "smtp" || !view.RestartPending || view.State != "not-tested" {
		t.Fatal("SMTP reconnect did not save a pending connection")
	}
	if view := read(console, http.MethodPost, route+"/test", `{"expectedRevision":4,"recipient":"`+refusedRecipient+`"}`, http.StatusOK); view.State != "failed" {
		t.Fatal("SMTP recipient refusal was not reflected in the saved connection")
	}
	if view := read(console, http.MethodPost, route+"/test", `{"expectedRevision":4,"recipient":"`+testRecipient+`"}`, http.StatusOK); view.State != "usable" || !view.RestartPending {
		t.Fatal("SMTP test was not accepted on the saved connection before restart")
	}
	if err := pool.QueryRow(ctx, `SELECT value::text FROM runtime_settings WHERE key='mail.connection'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, smtpCredential) || strings.Contains(stored, testRecipient) || strings.Contains(stored, smtpSender) {
		t.Fatal("SMTP settings persisted plaintext")
	}
	console.stop()
	console = startConsole()
	if view := read(console, http.MethodGet, route, "", http.StatusOK); view.Revision != 4 || view.Transport != "smtp" || view.FromAddress != smtpSender || view.RestartPending || view.State != "usable" {
		t.Fatal("restart did not load the tested SMTP connection")
	}
	if restored := readSavedSchedule(console); !restored.NextDueAt.Equal(nextDue) || restored.LastDigest == nil || !restored.LastDigest.DueAt.Equal(secondDue) || restored.LastDigest.Sent != 1 {
		t.Fatal("SMTP reconnect did not restore the same schedule and delivery history")
	}
	deliverReport(console, nextDue)
	deliver(console, true)
	checkSMTP()

	mu.Lock()
	observed, observedReports := slices.Clone(sends), slices.Clone(reportSends)
	mu.Unlock()
	if want := []sentMail{
		{"Bearer " + firstCredential, "first-sender@example.test", oidcOnlyContact},
		{"Bearer " + nextCredential, "next-sender@example.test", oidcOnlyContact},
	}; !slices.Equal(observedReports, want) {
		t.Fatalf("fixture transport saw incorrect report senders or recipients across %d sends", len(observedReports))
	}
	if want := []sentMail{
		{"Bearer " + firstCredential, "first-sender@example.test", "refused@example.test"},
		{"Bearer " + firstCredential, "first-sender@example.test", "unmatched@example.test"},
		{"Bearer " + firstCredential, "first-sender@example.test", testRecipient},
		{"Bearer " + firstCredential, "first-sender@example.test", sinkRecipient},
		{"Bearer " + firstCredential, "first-sender@example.test", sinkRecipient},
		{"Bearer " + nextCredential, "next-sender@example.test", sinkRecipient},
		{"Bearer " + nextCredential, "next-sender@example.test", sinkRecipient},
	}; !slices.Equal(observed, want) {
		t.Fatalf("fixture transport saw incorrect credentials, senders or recipients across %d sends", len(observed))
	}
	var auditCount int
	var history string
	if err := pool.QueryRow(ctx, `SELECT count(*), jsonb_agg(data)::text FROM audit_events WHERE event_type='settings.runtime.changed' AND data->>'key'='mail.connection'`).Scan(&auditCount, &history); err != nil || auditCount != 4 {
		t.Fatalf("mail configuration audit count=%d: %v", auditCount, err)
	}
	for _, private := range []string{firstCredential, nextCredential, smtpCredential, testRecipient, sinkRecipient, "example.test", "Ciphertext"} {
		if strings.Contains(history, private) {
			t.Fatal("audit disclosed a mail value")
		}
	}
}
