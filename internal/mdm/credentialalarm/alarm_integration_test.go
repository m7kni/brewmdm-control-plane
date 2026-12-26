package credentialalarm_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/push"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

const (
	sentinelHint   = "account-hint-sentinel@example.invalid"
	sentinelServer = "server-name-sentinel"
	sentinelUUID   = "server-uuid-sentinel"
)

type tickSource struct {
	alarm *ade.TokenExpiryAlarm
	err   error
	reads int
}

func (s *tickSource) ExpiryAlarm(ctx context.Context) (*ade.TokenExpiryAlarm, error) {
	s.reads++
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("custody read was not bounded")
	}
	if s.err != nil || s.alarm == nil {
		return nil, s.err
	}
	copied := *s.alarm
	return &copied, nil
}

type unusedCipher struct{}

func (unusedCipher) Seal(context.Context, string, []byte) (endpointsecret.SealedValue, error) {
	return endpointsecret.SealedValue{}, errors.New("unused")
}
func (unusedCipher) Open(context.Context, string, endpointsecret.SealedValue) ([]byte, error) {
	return nil, errors.New("unused")
}

func startAlarmDatabase(ctx context.Context, t *testing.T) *pgxpool.Pool {
	t.Helper()
	return startAlarmHarness(ctx, t).ApplicationPool()
}

func startAlarmHarness(ctx context.Context, t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	owner, sink := uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
		{`INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, []any{owner}},
		{`INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, []any{sink, uuid.New(), uuid.New(), owner}},
		{`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'mdm.credential.expiring',$3,clock_timestamp())`, []any{uuid.New(), sink, owner}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func count(ctx context.Context, t *testing.T, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Repeated maintenance ticks emit one ADE notification per (token expiry,
// window): the 60-day, 30-day and expired windows each alarm once, a renewed
// token alarms afresh, and missing custody or a token beyond 60 days is not
// an alarm. Nothing derived from server identity or the account hint is
// stored or published.
func TestReportADETokenExpiryDeduplicatesAcrossRepeatedTicks(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := startAlarmDatabase(ctx, t)
	service, err := notification.NewService(pool, unusedCipher{})
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	source := &tickSource{}
	tick := func(want bool) {
		t.Helper()
		recorded, err := credentialalarm.ReportADETokenExpiry(ctx, pool, source, service)
		if err != nil || recorded != want {
			t.Fatalf("ReportADETokenExpiry() = (%v, %v), want (%v, nil)", recorded, err, want)
		}
	}
	alarm := func(expiry time.Time, days int, expired bool) *ade.TokenExpiryAlarm {
		return &ade.TokenExpiryAlarm{Version: uuid.NewString(), ServerUUID: sentinelUUID, ServerName: sentinelServer, AccountHint: sentinelHint, ExpiresAt: expiry, WindowDays: days, Expired: expired}
	}

	tick(false) // no ADE custody configured
	source.err = ade.ErrCustodyUnavailable
	tick(false)
	source.err = nil

	source.alarm = alarm(expiresAt, 60, false)
	tick(true)
	tick(false)
	tick(false)
	source.alarm = alarm(expiresAt, 30, false)
	tick(true)
	tick(false)
	source.alarm = alarm(expiresAt, 7, true)
	tick(true)
	tick(false)
	renewed := expiresAt.Add(365 * 24 * time.Hour)
	source.alarm = alarm(renewed, 60, false)
	tick(true)
	tick(false)

	if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='ade-token'`); got != 4 {
		t.Fatalf("ADE alarm claims=%d, want 4", got)
	}
	for _, want := range []struct {
		expiry time.Time
		window string
	}{{expiresAt, "60d"}, {expiresAt, "30d"}, {expiresAt, "expired"}, {renewed, "60d"}} {
		if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='ade-token' AND expires_at=$1 AND alarm_window=$2`, want.expiry, want.window); got != 1 {
			t.Fatalf("claim (%s, %s)=%d, want 1", want.expiry, want.window, got)
		}
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM notification_deliveries d JOIN mdm_credential_expiry_alarms a ON a.id=d.event_record_id`); got != 4 {
		t.Fatalf("notification deliveries for ADE claims=%d, want 4", got)
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested'`); got != 4 {
		t.Fatalf("notification intents=%d, want 4", got)
	}
	for _, sentinel := range []string{sentinelHint, sentinelServer, sentinelUUID} {
		if got := count(ctx, t, pool, `SELECT (SELECT count(*) FROM mdm_credential_expiry_alarms a WHERE row_to_json(a)::text LIKE '%'||$1||'%')+(SELECT count(*) FROM outbox_events o WHERE row_to_json(o)::text LIKE '%'||$1||'%')+(SELECT count(*) FROM notification_deliveries d WHERE row_to_json(d)::text LIKE '%'||$1||'%')`, sentinel); got != 0 {
			t.Fatalf("custody identity leaked into alarm or notification state: %d rows", got)
		}
	}
	if source.reads != 11 {
		t.Fatalf("custody reads=%d, want one per tick", source.reads)
	}
}

// The push certificate alarm is window-aware on the same schedule and keyed
// by (expiry instant, window): repeated ticks inside a window record nothing
// and each later window or replacement certificate records once.
func TestReportCertificateExpiringDeduplicatesByExpiryAndWindow(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := startAlarmDatabase(ctx, t)
	recorder, err := push.NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	seed := func(expiry time.Time) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint,updated_at) VALUES('push-certificate','test-only-reference','1','com.apple.mgmt.test',$1,'test',clock_timestamp()) ON CONFLICT(credential_kind) DO UPDATE SET expires_at=EXCLUDED.expires_at,updated_at=EXCLUDED.updated_at`, expiry); err != nil {
			t.Fatal(err)
		}
	}
	tick := func(want bool) {
		t.Helper()
		recorded, err := recorder.ReportCertificateExpiring(ctx)
		if err != nil || recorded != want {
			t.Fatalf("ReportCertificateExpiring() = (%v, %v), want (%v, nil)", recorded, err, want)
		}
	}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	tick(false) // no certificate
	seed(now.Add(90 * day).Truncate(time.Microsecond))
	tick(false) // beyond 60 days
	first := now.Add(45 * day).Truncate(time.Microsecond)
	seed(first)
	tick(true)
	tick(false)
	tick(false)
	second := now.Add(20 * day).Truncate(time.Microsecond)
	seed(second)
	tick(true)
	tick(false)
	expired := now.Add(-time.Hour).Truncate(time.Microsecond)
	seed(expired)
	tick(true)
	tick(false)
	for _, want := range []struct {
		expiry time.Time
		window string
	}{{first, "60d"}, {second, "30d"}, {expired, "expired"}} {
		if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='push-certificate' AND expires_at=$1 AND alarm_window=$2`, want.expiry, want.window); got != 1 {
			t.Fatalf("push claim (%s, %s)=%d, want 1", want.expiry, want.window, got)
		}
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM audit_events WHERE event_type='mdm.push-certificate.expiring'`); got != 3 {
		t.Fatalf("push expiring audit events=%d, want 3", got)
	}
	// Each audit fact carries its claim's exact instant, which is how the
	// notification email reads the stored window back.
	if got := count(ctx, t, pool, `SELECT count(*) FROM audit_events e JOIN mdm_credential_expiry_alarms a ON a.credential_kind='push-certificate' AND a.expires_at=(e.data->>'expiresAt')::timestamptz AND a.recorded_at=e.occurred_at WHERE e.event_type='mdm.push-certificate.expiring'`); got != 3 {
		t.Fatalf("push audit facts matched to claims=%d, want 3", got)
	}
}

type tlsTickSource struct {
	expiry time.Time
	err    error
	reads  int
}

func (s *tlsTickSource) ChainExpiry(ctx context.Context) (time.Time, error) {
	s.reads++
	if _, bounded := ctx.Deadline(); !bounded {
		return time.Time{}, errors.New("TLS observation was not bounded")
	}
	return s.expiry, s.err
}

// The TLS chain lifecycle alarms on the shared schedule once per (chain
// expiry, window) through the MDMCredentialExpiring catalogue entry; every
// observation replaces the chain's current expiry, so the Owner read shows
// the latest claim at the observed expiry and a renewed chain clears it. A
// failed observation stores nothing new but still escalates on the stored
// expiry; with nothing stored it claims nothing.
func TestReportTLSChainExpiryAlarmsOncePerWindowAndFollowsRenewal(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := startAlarmDatabase(ctx, t)
	service, err := notification.NewService(pool, unusedCipher{})
	if err != nil {
		t.Fatal(err)
	}
	reads, err := credentialalarm.NewReadService(pool)
	if err != nil {
		t.Fatal(err)
	}
	session := ownerSession(ctx, t, pool)
	active := func() map[credentialalarm.Kind]credentialalarm.ActiveAlarm {
		t.Helper()
		read, err := reads.Active(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		out := map[credentialalarm.Kind]credentialalarm.ActiveAlarm{}
		for _, alarm := range read.Alarms {
			out[alarm.Kind] = alarm
		}
		return out
	}
	source := &tlsTickSource{}
	tick := func(want bool) {
		t.Helper()
		recorded, err := credentialalarm.ReportTLSChainExpiry(ctx, pool, source, service)
		if err != nil || recorded != want {
			t.Fatalf("ReportTLSChainExpiry() = (%v, %v), want (%v, nil)", recorded, err, want)
		}
	}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	failing := func(want bool) {
		t.Helper()
		recorded, err := credentialalarm.ReportTLSChainExpiry(ctx, pool, source, service)
		if recorded != want || !errors.Is(err, credentialalarm.ErrTLSChainUnverified) {
			t.Fatalf("failed observation = (%v, %v), want (%v, ErrTLSChainUnverified)", recorded, err, want)
		}
	}

	// With nothing ever observed, a failed observation records and claims nothing.
	source.err = credentialalarm.ErrTLSChainUnverified
	failing(false)
	if got := count(ctx, t, pool, `SELECT (SELECT count(*) FROM mdm_tls_chain_observations)+(SELECT count(*) FROM mdm_credential_expiry_alarms)`); got != 0 {
		t.Fatalf("failed first observation stored %d rows", got)
	}
	source.err = nil

	source.expiry = now.Add(90 * day)
	tick(false) // beyond 60 days: observed, no alarm
	if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_tls_chain_observations`); got != 1 {
		t.Fatalf("observations=%d, want 1", got)
	}
	expiring := now.Add(45*day + 123456789*time.Nanosecond)
	source.expiry = expiring
	tick(true)
	tick(false)
	alarm, ok := active()[credentialalarm.KindTLSChain]
	if !ok || alarm.Window != credentialalarm.Window60 || !alarm.ExpiresAt.Equal(expiring.UTC().Truncate(time.Microsecond)) {
		t.Fatalf("TLS alarm=%+v present=%v, want 60d at %s", alarm, ok, expiring)
	}
	source.expiry = now.Add(10 * day)
	tick(true)
	tick(false)
	if alarm := active()[credentialalarm.KindTLSChain]; alarm.Window != credentialalarm.Window14 {
		t.Fatalf("TLS alarm window=%q, want 14d", alarm.Window)
	}

	// A failed observation records no new observation and keeps the alarm.
	source.err = credentialalarm.ErrTLSChainUnverified
	failing(false)
	if alarm := active()[credentialalarm.KindTLSChain]; alarm.Window != credentialalarm.Window14 {
		t.Fatal("a failed observation cleared the alarm")
	}
	// Time passes while the probe keeps failing: the stored expiry is now 3
	// days out (moved here, as the clock cannot be), so the failed
	// observation still escalates to the 7-day window on the stored expiry.
	stored := now.Add(3 * day).UTC().Truncate(time.Microsecond)
	if _, err := pool.Exec(ctx, `UPDATE mdm_tls_chain_observations SET expires_at=$1,observed_at=$2`, stored, now); err != nil {
		t.Fatal(err)
	}
	failing(true)
	failing(false)
	if alarm := active()[credentialalarm.KindTLSChain]; alarm.Window != credentialalarm.Window7 || !alarm.ExpiresAt.Equal(stored) {
		t.Fatalf("TLS alarm=%+v, want 7d at the stored expiry %s", alarm, stored)
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_tls_chain_observations WHERE expires_at=$1 AND observed_at=$2`, stored, now); got != 1 {
		t.Fatal("a failed observation rewrote the stored observation")
	}
	// The stored expiry passes while the probe still fails: the failed
	// observation reaches the expired window on the stored expiry.
	lapsed := now.Add(-time.Hour).UTC().Truncate(time.Microsecond)
	if _, err := pool.Exec(ctx, `UPDATE mdm_tls_chain_observations SET expires_at=$1`, lapsed); err != nil {
		t.Fatal(err)
	}
	failing(true)
	failing(false)
	if alarm := active()[credentialalarm.KindTLSChain]; alarm.Window != credentialalarm.WindowExpired || !alarm.ExpiresAt.Equal(lapsed) {
		t.Fatalf("TLS alarm=%+v, want expired at the stored expiry %s", alarm, lapsed)
	}
	source.err = nil

	source.expiry = now.Add(-2 * time.Hour)
	tick(true)
	if alarm := active()[credentialalarm.KindTLSChain]; alarm.Window != credentialalarm.WindowExpired {
		t.Fatalf("TLS alarm window=%q, want expired", alarm.Window)
	}

	source.expiry = now.Add(365 * day) // renewed
	tick(false)
	if _, ok := active()[credentialalarm.KindTLSChain]; ok {
		t.Fatal("renewed chain still shows its earlier alarm")
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='tls-chain'`); got != 5 {
		t.Fatalf("TLS claims=%d, want 5", got)
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM notification_deliveries d JOIN mdm_credential_expiry_alarms a ON a.id=d.event_record_id WHERE a.credential_kind='tls-chain'`); got != 5 {
		t.Fatalf("notification deliveries for TLS claims=%d, want 5", got)
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_tls_chain_observations`); got != 1 {
		t.Fatalf("observations=%d, want the one current observation", got)
	}
	if source.reads != 13 {
		t.Fatalf("observations read=%d, want one per tick", source.reads)
	}
}

func ownerSession(ctx context.Context, t *testing.T, pool *pgxpool.Pool) auth.Session {
	t.Helper()
	user, sid, identity := uuid.New(), uuid.New(), uuid.New()
	token, csrf := sha256.Sum256([]byte("tls-alarm-token")), sha256.Sum256([]byte("tls-alarm-csrf"))
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: user, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	testdb.SeedStartupBoundIdentity(ctx, t, pool, identity, user)
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, identity, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	return auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
}
