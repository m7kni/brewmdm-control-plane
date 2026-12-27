package notification

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/delivery"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const emergencySigningKey = "synthetic-emergency-signing-key"

// emergencyReceiver is a real TLS webhook receiver. It answers 500 to its first
// failFirst requests and 200 afterwards, and keeps every request it saw.
type emergencyReceiver struct {
	server    *httptest.Server
	mu        sync.Mutex
	failFirst int
	requests  []emergencyRequest
}

type emergencyRequest struct {
	status    int
	body      []byte
	timestamp string
	signature string
}

func newEmergencyReceiver(t *testing.T, failFirst int) *emergencyReceiver {
	t.Helper()
	receiver := &emergencyReceiver{failFirst: failFirst}
	receiver.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("receiver read: %v", err)
		}
		receiver.mu.Lock()
		status := http.StatusOK
		if len(receiver.requests) < receiver.failFirst {
			status = http.StatusInternalServerError
		}
		receiver.requests = append(receiver.requests, emergencyRequest{status: status, body: body, timestamp: r.Header.Get("X-BrewMDM-Timestamp"), signature: r.Header.Get("X-BrewMDM-Signature")})
		receiver.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(receiver.server.Close)
	return receiver
}

func (receiver *emergencyReceiver) seen() []emergencyRequest {
	receiver.mu.Lock()
	defer receiver.mu.Unlock()
	return append([]emergencyRequest(nil), receiver.requests...)
}

func (receiver *emergencyReceiver) accepted() []emergencyRequest {
	var accepted []emergencyRequest
	for _, request := range receiver.seen() {
		if request.status == http.StatusOK {
			accepted = append(accepted, request)
		}
	}
	return accepted
}

// sender is the production WebhookSender, pinned to the receiver's listener.
// The host name is the one the test server's certificate is valid for.
func (receiver *emergencyReceiver) sender(t *testing.T) *WebhookSender {
	t.Helper()
	target, err := url.Parse(receiver.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := NewWebhookSender(WebhookLimits{MaximumBodyBytes: 64 << 10, Timeout: 10 * time.Second}, []string{"example.com"}, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.8")}}, nil
	}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", target.Host)
	})
	if err != nil {
		t.Fatal(err)
	}
	sender.tlsConfig = receiver.server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	return sender
}

type emergencyHarness struct {
	*automationFixture
	pool     *pgxpool.Pool
	receiver *emergencyReceiver
	drainer  *outbox.Drainer
	bridge   *AuditBridgeDispatcher
	user     uuid.UUID
}

// newEmergencyHarness wires the real audit bridge, notification dispatcher and
// outbox drainer through the production composite dispatcher.
func newEmergencyHarness(t *testing.T, failFirst int, events ...EventType) (context.Context, *emergencyHarness) {
	t.Helper()
	ctx, f := newAutomationFixture(t)
	h := &emergencyHarness{automationFixture: f, pool: f.harness.ApplicationPool(), receiver: newEmergencyReceiver(t, failFirst), user: uuid.New()}
	f.dispatcher.sender = h.receiver.sender(t)
	if _, err := h.pool.Exec(ctx, "WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id) INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person", h.user); err != nil {
		t.Fatal(err)
	}
	if len(events) > 0 {
		sink, err := f.service.CreateSink(ctx, f.session, SinkInput{Kind: "webhook", URL: "https://example.com/emergency", SigningKey: emergencySigningKey})
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			if _, err := f.service.Subscribe(ctx, f.session, SubscriptionInput{SinkID: sink.ID, EventType: event}); err != nil {
				t.Fatal(err)
			}
		}
	}
	wakeup, err := outbox.NewPostgresAuditWakeupSink(h.pool)
	if err != nil {
		t.Fatal(err)
	}
	h.bridge, err = NewAuditBridgeDispatcher(h.pool, wakeup, f.service)
	if err != nil {
		t.Fatal(err)
	}
	composite, err := delivery.NewCompositeDispatcher(h.bridge, refusingReportDigest{t: t}, f.dispatcher)
	if err != nil {
		t.Fatal(err)
	}
	h.drainer, err = outbox.NewDrainer(h.pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Millisecond}, composite, notificationTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, h
}

type refusingReportDigest struct{ t *testing.T }

func (dispatcher refusingReportDigest) Dispatch(context.Context, outbox.Delivery) error {
	dispatcher.t.Error("report digest dispatcher must not be reached")
	return ErrInvalid
}

func (h *emergencyHarness) append(ctx context.Context, t *testing.T, entry audit.Entry, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, h.pool, pgx.TxOptions{}, func(tx pgx.Tx) error { return audit.NewPostgresAppender().Append(ctx, tx, entry) }); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := h.pool.QueryRow(ctx, "SELECT id::text FROM audit_events ORDER BY occurred_at DESC, id DESC LIMIT 1").Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// drain runs the real drainer until nothing is claimable.
func (h *emergencyHarness) drain(ctx context.Context, t *testing.T) {
	t.Helper()
	for range 50 {
		processed, err := h.drainer.ProcessOne(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !processed {
			return
		}
	}
	t.Fatal("outbox did not drain")
}

func (h *emergencyHarness) auditDelivery(ctx context.Context, t *testing.T, auditID string) outbox.Delivery {
	t.Helper()
	delivery := outbox.Delivery{Topic: outbox.TopicAuditEventRecorded, AuditEventID: auditID}
	if err := h.pool.QueryRow(ctx, "SELECT id::text FROM outbox_events WHERE topic='audit.event-recorded' AND payload->>'auditEventId'=$1", auditID).Scan(&delivery.ID); err != nil {
		t.Fatal(err)
	}
	return delivery
}

func (h *emergencyHarness) count(ctx context.Context, t *testing.T, query string, args ...any) int {
	t.Helper()
	var count int
	if err := h.pool.QueryRow(ctx, query, args...).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// assertEmergencyPayload pins the delivered body to the public webhook
// contract: the closed v2 key set, the event record the audit event id names,
// no subject or related reference, and nothing about the user or the provider.
func (h *emergencyHarness) assertEmergencyPayload(t *testing.T, request emergencyRequest, wantEvent EventType, auditID string) {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(request.body, &payload); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(payload))
	for key := range payload {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "consoleUrl,eventRecordId,eventType,occurredAt,related,schemaVersion,subject" {
		t.Fatalf("payload keys = %v, body %s", keys, request.body)
	}
	if payload["schemaVersion"] != float64(WebhookSchemaVersion) || payload["eventType"] != string(wantEvent) || payload["eventRecordId"] != auditID {
		t.Fatalf("payload = %s, want %s for audit event %s", request.body, wantEvent, auditID)
	}
	if payload["subject"] != nil || payload["related"] != nil {
		t.Fatalf("emergency payload named a subject or related reference: %s", request.body)
	}
	if !strings.HasSuffix(payload["consoleUrl"].(string), "recordId="+auditID) {
		t.Fatalf("consoleUrl = %v", payload["consoleUrl"])
	}
	// The user's id is in the audit row; the notification must not carry it, and
	// no provider subject or claim vocabulary may appear.
	for _, forbidden := range []string{h.user.String(), "generation", "claim", "entitlement", "provider", "issuer", "oidc"} {
		if strings.Contains(strings.ToLower(string(request.body)), forbidden) {
			t.Fatalf("emergency payload contains %q: %s", forbidden, request.body)
		}
	}
	if err := VerifyWebhookPayload(time.Now(), request.timestamp, request.signature, request.body, []byte(emergencySigningKey)); err != nil {
		t.Fatalf("webhook signature did not verify: %v", err)
	}
}

func TestEmergencyAccessAuditEventIsDeliveredToWebhookAndRetriedAfterFailure(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 1, EmergencyAccessUsed)
	entry, err := audit.NewOIDCEmergencyUse(audit.OIDCEmergencySignedIn, h.user.String(), 1)
	auditID := h.append(ctx, t, entry, err)

	// First pass: the bridge publishes the event and the dispatcher meets a 500.
	h.drain(ctx, t)
	seen := h.receiver.seen()
	if len(seen) != 1 || seen[0].status != http.StatusInternalServerError {
		t.Fatalf("first pass receiver saw %d requests (%+v), want one 500", len(seen), seen)
	}
	var delivered, failed *time.Time
	if err := h.pool.QueryRow(ctx, "SELECT delivered_at, failed_at FROM notification_deliveries WHERE event_record_id=$1", auditID).Scan(&delivered, &failed); err != nil {
		t.Fatal(err)
	}
	if delivered != nil || failed == nil {
		t.Fatalf("after the 500: delivered=%v failed=%v", delivered, failed)
	}
	if got := h.count(ctx, t, "SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested' AND dead_lettered_at IS NULL AND delivered_at IS NULL"); got != 1 {
		t.Fatalf("pending notification intents after the 500 = %d, want the one retained for retry", got)
	}

	// The retry is held back by the outbox back-off; nothing is resent early.
	h.drain(ctx, t)
	if got := len(h.receiver.seen()); got != 1 {
		t.Fatalf("receiver saw %d requests before the back-off elapsed, want 1", got)
	}
	if _, err := h.pool.Exec(ctx, "UPDATE outbox_events SET available_at=clock_timestamp()-interval '1 second',lease_until=NULL WHERE topic='notification.delivery-requested' AND delivered_at IS NULL"); err != nil {
		t.Fatal(err)
	}
	h.drain(ctx, t)

	seen = h.receiver.seen()
	if len(seen) != 2 || seen[1].status != http.StatusOK {
		t.Fatalf("receiver saw %+v, want a 500 then a 200", seen)
	}
	if got := h.receiver.accepted(); len(got) != 1 {
		t.Fatalf("accepted deliveries = %d, want 1", len(got))
	}
	h.assertEmergencyPayload(t, seen[1], EmergencyAccessUsed, auditID)
	if err := h.pool.QueryRow(ctx, "SELECT delivered_at, failed_at FROM notification_deliveries WHERE event_record_id=$1", auditID).Scan(&delivered, &failed); err != nil || delivered == nil || failed != nil {
		t.Fatalf("after the retry: delivered=%v failed=%v err=%v", delivered, failed, err)
	}
}

func TestEmergencyAccessAuditReplayDeliversExactlyOnce(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, EmergencyAccessUsed)
	entry, err := audit.NewOIDCEmergencyUse(audit.OIDCEmergencySignedIn, h.user.String(), 1)
	auditID := h.append(ctx, t, entry, err)
	delivery := h.auditDelivery(ctx, t, auditID)
	// Two direct dispatches of the same audit delivery, then the drainer replays
	// the still-pending wakeup a third time.
	for range 2 {
		if err := h.bridge.Dispatch(ctx, delivery); err != nil {
			t.Fatal(err)
		}
	}
	h.drain(ctx, t)
	if got := h.receiver.accepted(); len(got) != 1 {
		t.Fatalf("receiver accepted %d deliveries for one audit event, want 1", len(got))
	}
	if got := len(h.receiver.seen()); got != 1 {
		t.Fatalf("receiver saw %d requests, want 1", got)
	}
	if got := h.count(ctx, t, "SELECT count(*) FROM notification_event_records WHERE id=$1", auditID); got != 1 {
		t.Fatalf("event records for the audit id = %d, want 1", got)
	}
	if got := h.count(ctx, t, "SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1", auditID); got != 1 {
		t.Fatalf("delivery rows for the audit id = %d, want 1", got)
	}
	h.assertEmergencyPayload(t, h.receiver.accepted()[0], EmergencyAccessUsed, auditID)
}

func TestEmergencyAuditEventsMapToTheirNotificationEventsOnly(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, EmergencyAccessUsed, EmergencyAccessDenied)
	connection := uuid.NewString()
	type build struct {
		name  string
		entry func() (audit.Entry, error)
		want  EventType
	}
	for _, c := range []build{
		{"signed-in", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyUse(audit.OIDCEmergencySignedIn, h.user.String(), 1)
		}, EmergencyAccessUsed},
		{"elevated", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyUse(audit.OIDCEmergencyElevated, h.user.String(), 1)
		}, EmergencyAccessUsed},
		{"denied with owner", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyDenied(h.user.String(), 1, audit.OIDCEmergencyEntitlementMissing)
		}, EmergencyAccessDenied},
		{"denied without owner", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyDenied("", 1, audit.OIDCEmergencyStaleGeneration)
		}, EmergencyAccessDenied},
		{"bootstrapped", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyUse(audit.OIDCEmergencyBootstrapped, h.user.String(), 1)
		}, ""},
		{"binding replaced", func() (audit.Entry, error) {
			return audit.NewOIDCBindingReplaced(connection, 1, 1, audit.OIDCBindingInitialised)
		}, ""},
	} {
		entry, err := c.entry()
		auditID := h.append(ctx, t, entry, err)
		if err := h.bridge.Dispatch(ctx, h.auditDelivery(ctx, t, auditID)); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got string
		err = h.pool.QueryRow(ctx, "SELECT event_type FROM notification_event_records WHERE id=$1", auditID).Scan(&got)
		switch {
		case c.want == "" && err == nil:
			t.Fatalf("%s produced a %s notification record, want none", c.name, got)
		case c.want == "" && !errors.Is(err, pgx.ErrNoRows):
			t.Fatalf("%s: %v", c.name, err)
		case c.want != "" && (err != nil || got != string(c.want)):
			t.Fatalf("%s record = %q err=%v, want %s", c.name, got, err, c.want)
		}
	}
	// Drain everything the bridge queued: exactly the four mapped events reach
	// the receiver, none for the two unmapped ones.
	h.drain(ctx, t)
	if got := h.count(ctx, t, "SELECT count(*) FROM notification_event_records"); got != 4 {
		t.Fatalf("notification records = %d, want 4", got)
	}
	counts := map[string]int{}
	for _, request := range h.receiver.accepted() {
		var payload struct {
			EventType string `json:"eventType"`
		}
		if err := json.Unmarshal(request.body, &payload); err != nil {
			t.Fatal(err)
		}
		counts[payload.EventType]++
	}
	if len(h.receiver.seen()) != 4 || counts["security.emergency-access.used"] != 2 || counts["security.emergency-access.denied"] != 2 {
		t.Fatalf("receiver event counts = %v over %d requests, want used=2 denied=2", counts, len(h.receiver.seen()))
	}
	// The mapping table, not the data, decides: an unmapped name never maps.
	for _, name := range []audit.FoundationEventName{audit.OIDCEmergencyBootstrapped, audit.OIDCBindingReplaced} {
		if _, ok := notificationEventForAudit(string(name), ""); ok {
			t.Fatalf("%s must not map to a notification event", name)
		}
	}
}

func TestEmergencyAccessAuditEventsReachConfiguredEmail(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0)
	const recipient = "emergency-alerts@example.test"
	sink, used := h.subscribedSink(ctx, t, SinkInput{Kind: "email", Recipient: recipient}, EmergencyAccessUsed)
	denied, err := h.service.Subscribe(ctx, h.session, SubscriptionInput{SinkID: sink.ID, EventType: EmergencyAccessDenied})
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name  string
		entry func() (audit.Entry, error)
		sub   SubscriptionView
		label string
	}{
		{"sign-in", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyUse(audit.OIDCEmergencySignedIn, h.user.String(), 1)
		}, used, "Emergency access used"},
		{"in-session confirmation", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyUse(audit.OIDCEmergencyElevated, h.user.String(), 1)
		}, used, "Emergency access used"},
		{"denial with Owner", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyDenied(h.user.String(), 1, audit.OIDCEmergencyEntitlementMissing)
		}, denied, "Emergency access denied"},
		{"denial without Owner", func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyDenied("", 1, audit.OIDCEmergencyStaleGeneration)
		}, denied, "Emergency access denied"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			sender := &recordingEmailSender{receipt: email.Receipt{Queued: []string{recipient}}}
			h.dispatcher.emailSender = sender
			entry, err := scenario.entry()
			id := h.append(ctx, t, entry, err)
			h.drain(ctx, t)
			message := sender.message
			if len(message.To) != 1 || message.To[0] != recipient {
				t.Fatalf("configured recipient did not receive the emergency email (recipient count %d)", len(message.To))
			}
			if h.count(ctx, t, `SELECT count(*) FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2 AND delivered_at IS NOT NULL AND failed_at IS NULL`, scenario.sub.ID, id) != 1 {
				t.Fatal("delivery was not recorded as successful")
			}
			var occurred time.Time
			if err := h.pool.QueryRow(ctx, `SELECT occurred_at FROM audit_events WHERE id=$1`, id).Scan(&occurred); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(message.Subject, scenario.label) {
				t.Fatal("email subject does not identify the alert")
			}
			const link = "https://console.example.test/activity/audit-export"
			if !strings.Contains(message.Text, link+"\n") || !strings.Contains(message.HTML, `href="`+link+`"`) {
				t.Error("email does not link to the fixed console audit page")
			}
			for _, body := range []string{message.Text, message.HTML} {
				for _, want := range []string{scenario.label, emailtmpl.FormatAbsolute(occurred)} {
					if !strings.Contains(body, want) {
						t.Errorf("email body is missing %q", want)
					}
				}
			}
			for _, forbidden := range []string{h.user.String(), id, recipient, "event record", "generation", "outcome", "entitlement-missing", "stale-generation", "claim", "token", "directory"} {
				if strings.Contains(strings.ToLower(message.Subject+message.Text+message.HTML), forbidden) {
					t.Fatal("emergency email contains private source detail")
				}
			}
		})
	}

	t.Run("unmapped or mismatched source never reaches transport", func(t *testing.T) {
		sender := &recordingEmailSender{}
		h.dispatcher.emailSender = sender
		entry, err := audit.NewOIDCEmergencyUse(audit.OIDCEmergencyBootstrapped, h.user.String(), 1)
		bootstrapID := h.append(ctx, t, entry, err)
		h.drain(ctx, t)
		if h.count(ctx, t, `SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1`, bootstrapID) != 0 {
			t.Fatal("unmapped audit fact scheduled an email")
		}
		entry, err = audit.NewOIDCEmergencyDenied("", 1, audit.OIDCEmergencyStaleGeneration)
		deniedID := h.append(ctx, t, entry, err)
		for _, id := range []string{bootstrapID, deniedID, uuid.NewString()} {
			if err := h.dispatcher.Dispatch(ctx, deliveryFor(used, id)); !errors.Is(err, ErrUnavailable) {
				t.Errorf("dispatch with an invalid audit source returned %v, want ErrUnavailable", err)
			}
		}
		if len(sender.message.To) != 0 {
			t.Fatal("invalid audit source reached email transport")
		}
	})
}

func TestEmergencyAuditEventStaysReadableWithoutNotificationConfiguration(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0)
	entry, err := audit.NewOIDCEmergencyUse(audit.OIDCEmergencySignedIn, h.user.String(), 1)
	auditID := h.append(ctx, t, entry, err)
	h.drain(ctx, t)
	if got := h.count(ctx, t, "SELECT count(*) FROM notification_event_records"); got != 0 {
		t.Fatalf("notification records without any subscription = %d, want 0", got)
	}
	if got := h.count(ctx, t, "SELECT count(*) FROM notification_deliveries"); got != 0 {
		t.Fatalf("notification deliveries without any subscription = %d, want 0", got)
	}
	if got := h.count(ctx, t, "SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested'"); got != 0 {
		t.Fatalf("notification intents without any subscription = %d, want 0", got)
	}
	if got := len(h.receiver.seen()); got != 0 {
		t.Fatalf("receiver saw %d requests with no sink configured", got)
	}
	// The console's audit log reads through auditexport.Service.Timeline.
	reader, err := auditexport.NewService(h.pool)
	if err != nil {
		t.Fatal(err)
	}
	page, err := reader.Timeline(ctx, auditexport.TimelineQuery{EventNames: []string{string(audit.OIDCEmergencySignedIn)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("timeline items = %+v, want the one emergency sign-in", page.Items)
	}
	item := page.Items[0]
	if item.ID != auditID || item.EventType != "oidc.emergency.signed-in" || item.ActorUserID == nil || *item.ActorUserID != h.user.String() || item.SubjectID == nil || *item.SubjectID != h.user.String() {
		t.Fatalf("timeline item = %+v", item)
	}
}

func TestWebhookSettlesAtStatusWithoutWaitingForResponseBody(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	_, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "webhook", URL: "https://example.com/emergency", SigningKey: emergencySigningKey}, OperationFailed)
	var calls atomic.Int32
	release := make(chan struct{})
	receiver := &emergencyReceiver{server: httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.WriteHeader(http.StatusOK)
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
			return
		}
		// The status is final but the receiver leaves the body open beyond the lease.
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))}
	defer receiver.server.Close()
	defer close(release)
	f.dispatcher.sender = receiver.sender(t)
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	d := deliveryFor(subscription, record)
	d.Attempts = 1
	if err := f.dispatcher.Dispatch(ctx, d); err == nil {
		t.Fatal("410 counted as delivered")
	}
	d.Attempts = 2
	lease, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := f.dispatcher.Dispatch(lease, d); err != nil {
		t.Fatalf("accepted webhook lost its receipt: %v", err)
	}
	d.Attempts = 3
	if err := f.dispatcher.Dispatch(ctx, d); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("webhook requests = %d, want one refusal and one acceptance", got)
	}
}
