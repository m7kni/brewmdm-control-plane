package notification

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The real Workflows shape: the signature is in the query, so the query is secret.
const (
	syntheticTeamsSig = "SYNTHETICSECRETSIG0123456789"
	syntheticTeamsURL = "https://prod-00.example.test:443/workflows/0123456789abcdef/triggers/manual/paths/invoke?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=" + syntheticTeamsSig
)

func TestTeamsSinkSealsURLDeliversCardRecordsFailureAndTestFires(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	sink, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "teams", URL: syntheticTeamsURL}, OperationFailed)
	if sink.Kind != "teams" || sink.Host != "prod-00.example.test" {
		t.Fatalf("sink=%+v", sink)
	}
	for _, refused := range []SinkInput{
		{Kind: "teams", DestinationSource: "process-configuration", Host: "prod-00.example.test"},
		{Kind: "teams", URL: syntheticTeamsURL, SigningKey: "unused"},
		{Kind: "teams", URL: "http://prod-00.example.test/x?sig=" + syntheticTeamsSig},
		{Kind: "slack", URL: syntheticTeamsURL},
		{Kind: "webhook", URL: syntheticTeamsURL, SigningKey: "k"},
	} {
		if _, err := f.service.CreateSink(ctx, f.session, refused); !errors.Is(err, ErrInvalid) {
			t.Fatalf("CreateSink(%+v)=%v want ErrInvalid", refused, err)
		}
	}
	sinks, err := f.service.ListSinks(ctx, f.session)
	listed, _ := json.Marshal(sinks)
	if err != nil || len(sinks) != 1 || sinks[0].Destination != "prod-00.example.test" || strings.Contains(string(listed), syntheticTeamsSig) {
		t.Fatalf("ListSinks()=%s err=%v", listed, err)
	}
	pool := f.harness.ApplicationPool()
	var stored []byte
	if err := pool.QueryRow(ctx, `SELECT endpoint_url_ciphertext FROM notification_sinks WHERE id=$1`, sink.ID).Scan(&stored); err != nil || strings.Contains(string(stored), syntheticTeamsSig) {
		t.Fatalf("teams URL is not sealed at rest: err=%v", err)
	}

	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	f.sender.err = errors.New("synthetic teams refusal")
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, record)); err == nil {
		t.Fatal("failed teams delivery reported success")
	}
	var failedAt, deliveredAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT failed_at,delivered_at FROM notification_deliveries WHERE event_record_id=$1`, record).Scan(&failedAt, &deliveredAt); err != nil || failedAt == nil || deliveredAt != nil {
		t.Fatalf("failure not recorded: failed=%v delivered=%v err=%v", failedAt, deliveredAt, err)
	}
	f.sender.err = nil
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, record)); err != nil {
		t.Fatal(err)
	}
	if f.sender.hook.URL != syntheticTeamsURL || len(f.sender.hook.Key) != 0 || !strings.Contains(string(f.sender.body), "application/vnd.microsoft.card.adaptive") || !strings.Contains(string(f.sender.body), "recordId="+record) {
		t.Fatalf("teams delivery url=%q body=%s", f.sender.hook.URL, f.sender.body)
	}
	if err := pool.QueryRow(ctx, `SELECT failed_at,delivered_at FROM notification_deliveries WHERE event_record_id=$1`, record).Scan(&failedAt, &deliveredAt); err != nil || failedAt != nil || deliveredAt == nil {
		t.Fatalf("success not recorded: failed=%v delivered=%v err=%v", failedAt, deliveredAt, err)
	}

	f.sender.body = nil
	sinkID, _ := uuid.Parse(sink.ID)
	if err := f.dispatcher.TestSink(ctx, sinkID); err != nil || !strings.Contains(string(f.sender.body), "notification.test") || !strings.Contains(string(f.sender.body), "AdaptiveCard") {
		t.Fatalf("TestSink err=%v body=%s", err, f.sender.body)
	}
}
func TestTeamsQueryNeverReachesErrorsAuditOrResponses(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	sink, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "teams", URL: syntheticTeamsURL}, OperationFailed)
	pool := f.harness.ApplicationPool()
	assertNoSig := func(label, text string) {
		t.Helper()
		// Any formatting of the full URL shows up as its path, scheme or query.
		for _, part := range []string{syntheticTeamsSig, "api-version", "sp=", "sv=", "/workflows", "https://", "?", "%2F"} {
			if strings.Contains(text, part) {
				t.Fatalf("%s leaks part of the Teams URL (%q): %s", label, part, text)
			}
		}
	}
	created, _ := json.Marshal(sink)
	assertNoSig("create response", string(created))
	// Updating the sink with a new query is accepted and answers with the host only.
	updated, err := f.service.UpdateSink(ctx, f.session, sink.ID, SinkInput{Kind: "teams", URL: syntheticTeamsURL + "x"})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(updated)
	assertNoSig("update response", string(body))

	// A real sender that cannot connect: the transport error carries the URL.
	limits := WebhookLimits{MaximumBodyBytes: 64 << 10, Timeout: time.Second}
	refuse := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("synthetic dial refusal")
	}
	resolve := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	sender, err := NewWebhookSender(limits, []string{"prod-00.example.test"}, resolve, refuse)
	if err != nil {
		t.Fatal(err)
	}
	err = sender.Send(ctx, Webhook{URL: syntheticTeamsURL, AllowQuery: true}, []byte("{}"))
	var transport *TransportError
	if !errors.As(err, &transport) || !errors.Is(err, ErrTransport) || transport.Host != "prod-00.example.test" {
		t.Fatalf("Send() error = %v, want a closed TransportError for the host", err)
	}
	if want := "deliver notification webhook: " + transport.Class + " (prod-00.example.test)"; err.Error() != want {
		t.Fatalf("Send() error text = %q, want exactly %q", err.Error(), want)
	}
	assertNoSig("transport error", err.Error())
	if err := sender.Send(ctx, Webhook{URL: syntheticTeamsURL}, []byte("{}")); !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("a query without AllowQuery = %v, want ErrUnsafeDestination", err)
	}

	// Through the dispatcher, with its own resolver, and through test delivery.
	f.dispatcher.sender = sender
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	err = f.dispatcher.Dispatch(ctx, deliveryFor(subscription, record))
	if err == nil {
		t.Fatal("dispatch to an unreachable sink succeeded")
	}
	assertNoSig("dispatch error", err.Error())
	sinkID, _ := uuid.Parse(sink.ID)
	err = f.dispatcher.TestSink(ctx, sinkID)
	if err == nil {
		t.Fatal("test delivery to an unreachable sink succeeded")
	}
	assertNoSig("test delivery error", err.Error())

	// Nothing stored in the audit or delivery tables, nor the listed sinks, holds it.
	var leaked int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM notification_audit_events WHERE row_to_json(notification_audit_events)::text LIKE '%'||$1||'%')
		+ (SELECT count(*) FROM notification_deliveries WHERE row_to_json(notification_deliveries)::text LIKE '%'||$1||'%')
		+ (SELECT count(*) FROM notification_subscriptions WHERE row_to_json(notification_subscriptions)::text LIKE '%'||$1||'%')`, syntheticTeamsSig).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("query stored in audit or delivery rows: %d err=%v", leaked, err)
	}
	listed, err := f.service.ListSinks(ctx, f.session)
	text, _ := json.Marshal(listed)
	assertNoSig("sink list", string(text))
	if err != nil {
		t.Fatal(err)
	}
}
