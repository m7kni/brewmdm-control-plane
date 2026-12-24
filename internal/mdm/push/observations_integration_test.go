package push

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/push"
	"github.com/micromdm/nanomdm/push/nanopush"
	"golang.org/x/net/http2"
)

func TestDispatchRecordsLatestProviderOutcome(t *testing.T) {
	t.Parallel()
	h, base, first := dispatchHarness(t)
	ctx := t.Context()
	second := seedPushEnrolment(ctx, t, h, "second-push-device", dispatchClock(t, h))
	unrelated := seedPushEnrolment(ctx, t, h, "unrelated-push-device", dispatchClock(t, h))
	pool := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_enrolments SET token_hex='bb' WHERE id=$1`, second)

	var responseErr, transportErr error
	var wrongToken bool
	var beforeReply func()
	var calls int
	provider := observationProvider(func(_ context.Context, infos []*mdm.Push) (map[string]*push.Response, error) {
		calls++
		if len(infos) != 1 {
			t.Fatalf("provider received %d pushes, want one covered claim", len(infos))
		}
		if beforeReply != nil {
			beforeReply()
		}
		if transportErr != nil {
			return nil, transportErr
		}
		token := infos[0].Token.String()
		if wrongToken {
			token = "cc"
		}
		return map[string]*push.Response{token: {Err: responseErr}}, nil
	})
	d, err := newPostgresDispatcher(pool, base.recorder, &countingCredentials{}, provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.providers.close)

	type observation struct {
		outcome, reason string
		at              time.Time
	}
	read := func(id uuid.UUID) (observation, error) {
		var result observation
		err := pool.QueryRow(ctx, `SELECT outcome, COALESCE(reason_class,''), observed_at FROM mdm_push_observations WHERE enrolment_id=$1`, id).Scan(&result.outcome, &result.reason, &result.at)
		return result, err
	}
	now := time.Now()
	d.pause.now = func() time.Time { return now }
	dispatch := func(id uuid.UUID, name string, wantCalls int) time.Time {
		t.Helper()
		// Park any retry from a different enrolment, then select just this claim.
		exec(`UPDATE mdm_push_dispatch SET due_at=clock_timestamp()+interval '1 hour'`)
		dispatchEnqueue(t, h, id, name)
		exec(`UPDATE mdm_push_dispatch SET due_at=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, id)
		before := dispatchClock(t, h)
		// Advance the provider clock with the forced due time.
		now = now.Add(time.Hour)
		previous := calls
		if worked, err := d.RunNext(ctx); err != nil || !worked || calls-previous != wantCalls {
			t.Fatalf("%s: worked=%v provider calls=%d error=%v", name, worked, calls-previous, err)
		}
		return before
	}
	dispatchAndObserve := func(id uuid.UUID, name, outcome, reason string) observation {
		t.Helper()
		before := dispatch(id, name, 1)
		got, err := read(id)
		if after := dispatchClock(t, h); err != nil || got.outcome != outcome || got.reason != reason || got.at.Before(before) || got.at.After(after) {
			t.Fatalf("%s: observation=%+v error=%v; want %s/%s with time from the database during the dispatch", name, got, err, outcome, reason)
		}
		return got
	}
	unchanged := func(id uuid.UUID, name string, previous observation) {
		t.Helper()
		got, err := read(id)
		if err != nil || got.outcome != previous.outcome || got.reason != previous.reason || !got.at.Equal(previous.at) {
			t.Fatalf("%s changed the latest observation: before=%+v after=%+v error=%v", name, previous, got, err)
		}
	}
	replyError := func(status int, reason string) error {
		return fmt.Errorf("push HTTP status: %d: %w", status, &nanopush.JSONPushError{Reason: reason})
	}

	firstAccepted := dispatchAndObserve(first, "accepted-first", "accepted", "")
	secondAccepted := dispatchAndObserve(second, "accepted-second", "accepted", "")

	// Retry policy and provider evidence are not the same. The top-level
	// error covers no token; even the matching response can carry a transport
	// error, and a missing response is not success.
	transportErr = replyError(503, "ServiceUnavailable")
	dispatch(first, "batch-error", 1)
	unchanged(first, "batch error", firstAccepted)
	transportErr = nil
	//nolint:staticcheck // SA1019: the legacy HTTP/2 transport uses the typed GOAWAY error.
	responseErr = http2.GoAwayError{ErrCode: http2.ErrCodeNo}
	dispatch(first, "transport-goaway", 1)
	unchanged(first, "GOAWAY", firstAccepted)
	responseErr = errors.New("synthetic unknown error")
	dispatch(first, "unknown-response-error", 1)
	unchanged(first, "unknown error", firstAccepted)
	responseErr, wrongToken = nil, true
	dispatch(first, "unmatched-reply", 1)
	unchanged(first, "unmatched reply", firstAccepted)
	wrongToken = false

	exec(`UPDATE mdm_enrolments SET topic='com.apple.mgmt.wrong' WHERE id=$1`, first)
	dispatch(first, "preflight-topic-mismatch", 0)
	unchanged(first, "preflight topic mismatch", firstAccepted)
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.routing-failure", first, 1)
	exec(`UPDATE mdm_enrolments SET topic='com.apple.mgmt.instance' WHERE id=$1`, first)

	beforeReply = func() {
		exec(`UPDATE mdm_push_dispatch SET lease_until=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, first)
	}
	dispatch(first, "stale-acceptance", 1)
	unchanged(first, "stale acceptance", firstAccepted)
	responseErr = replyError(410, "Unregistered")
	dispatch(first, "stale-token-rejection", 1)
	unchanged(first, "stale token rejection", firstAccepted)
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", first, 0)
	beforeReply = nil

	responseErr = replyError(403, "BadCertificate")
	firstAlarm := dispatchAndObserve(first, "certificate-alarm-first", "certificate_alarm", "")
	unchanged(second, "certificate alarm for another enrolment", secondAccepted)
	dispatchAndObserve(second, "certificate-alarm-second", "certificate_alarm", "")
	unchanged(first, "certificate alarm for another enrolment", firstAlarm)
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push-certificate.rejected", uuid.Nil, 1)

	responseErr = nil
	dispatchAndObserve(first, "accepted-again", "accepted", "")
	responseErr = replyError(400, "SyntheticUnknownReason")
	dispatchAndObserve(first, "unclassified-provider-rejection", "rejected", "other")
	responseErr = replyError(503, "ServiceUnavailable")
	dispatchAndObserve(first, "provider-retry", "rejected", "transient")
	responseErr = replyError(400, "DeviceTokenNotForTopic")
	dispatchAndObserve(first, "provider-routing-rejection", "rejected", "routing")
	responseErr = replyError(410, "Unregistered")
	dispatchAndObserve(first, "provider-token-rejection", "rejected", "token_dead")
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", first, 1)
	var enabled bool
	if err := pool.QueryRow(ctx, `SELECT enabled FROM mdm_enrolments WHERE id=$1`, first).Scan(&enabled); err != nil || enabled {
		t.Fatalf("provider token rejection did not disable push: enabled=%v error=%v", enabled, err)
	}
	if got, err := read(unrelated); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unrelated enrolment: observation=%+v error=%v; want no observation", got, err)
	}
}

type observationProvider func(context.Context, []*mdm.Push) (map[string]*push.Response, error)

func (provider observationProvider) NewPushProvider(*tls.Certificate) (push.PushProvider, error) {
	return provider, nil
}

func (provider observationProvider) Push(ctx context.Context, infos []*mdm.Push) (map[string]*push.Response, error) {
	return provider(ctx, infos)
}
