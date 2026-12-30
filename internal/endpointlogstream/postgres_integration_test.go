package endpointlogstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

func setInstanceLimits(repo *PostgresRepository, bytes, receipts int64) {
	repo.limits = func(context.Context, pgx.Tx) (runtimesettings.EndpointLogLimits, error) {
		return runtimesettings.EndpointLogLimits{DeviceBytes: bytes, InstanceBytes: bytes, DeviceRefusals: 1, InstanceRefusals: receipts}, nil
	}
}

func TestPostgresRepositoryAuthorizesPersistsAndReplaysAnImmutableBatch(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	operator := seedEndpointLogOwner(ctx, t, harness, authz.Operator)
	unsignedOwner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, unsignedOwner.ID); err != nil {
		t.Fatalf("sign the second Owner out of the provider: %v", err)
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	now := time.Now().UTC().Truncate(time.Microsecond)
	service.now = func() time.Time { return now }
	configuration := Configuration{
		DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}

	if err := service.Configure(ctx, operator, configuration); !errors.Is(err, ErrRefused) {
		t.Fatalf("operator Configure() error = %v, want %v", err, ErrRefused)
	}
	if err := service.Configure(ctx, owner, configuration); err != nil {
		t.Fatalf("owner Configure() error = %v", err)
	}
	raw := signedEndpointLogBatch(t, privateKey)
	accepted, replayed, err := service.Accept(ctx, tokenDigest, raw)
	if err != nil || replayed || accepted.Disposition != "accepted" {
		t.Fatalf("Accept() = receipt %+v replayed=%v error=%v", accepted, replayed, err)
	}
	replayedReceipt, replayed, err := service.Accept(ctx, tokenDigest, raw)
	if err != nil || !replayed || replayedReceipt.StreamReceiptID != accepted.StreamReceiptID || replayedReceipt.Disposition != "replayed" {
		t.Fatalf("replay = receipt %+v replayed=%v error=%v", replayedReceipt, replayed, err)
	}
	altered := append(append([]byte(nil), raw...), '\n')
	if _, _, err := service.Accept(ctx, tokenDigest, altered); !errors.Is(err, ErrRefused) {
		t.Fatalf("altered replay error = %v, want %v", err, ErrRefused)
	}
	setInstanceLimits(repository, int64(len(raw))-1, 2)
	refusedRaw := signedEndpointLogBatchWithID(t, privateKey, uuid.NewString())
	refused, replayed, err := service.Accept(ctx, tokenDigest, refusedRaw)
	if err != nil || replayed || refused.Disposition != "refused" || refused.StreamReceiptID == "" {
		t.Fatalf("quota refusal = receipt %+v replayed=%v error=%v", refused, replayed, err)
	}
	replayedRefusal, replayed, err := service.Accept(ctx, tokenDigest, refusedRaw)
	if err != nil || replayed || replayedRefusal.BatchID != refused.BatchID || replayedRefusal.FirstSequence != refused.FirstSequence || replayedRefusal.LastSequence != refused.LastSequence || replayedRefusal.StreamReceiptID != refused.StreamReceiptID || !replayedRefusal.ReceivedAt.Equal(refused.ReceivedAt) || replayedRefusal.Disposition != refused.Disposition {
		t.Fatalf("quota refusal replay = receipt %+v replayed=%v error=%v", replayedRefusal, replayed, err)
	}
	query := Query{
		DeviceID: deviceID, From: time.Unix(0, 0), To: time.Unix(2, 0),
	}
	if _, err := service.Query(ctx, unsignedOwner, query); !errors.Is(err, ErrRefused) {
		t.Fatalf("unproved owner session Query() error = %v, want %v", err, ErrRefused)
	}
	if _, err := service.Query(ctx, operator, query); !errors.Is(err, ErrRefused) {
		t.Fatalf("non-entitled operator Query() error = %v, want %v", err, ErrRefused)
	}
	result, err := service.Query(ctx, owner, query)
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	if result.Truncated || len(result.Records) != 1 || result.Records[0].DeviceID != deviceID || result.Records[0].Component != "daemon" || result.Records[0].Event != "daemon-started" {
		t.Fatalf("Query() result = %+v", result)
	}
	var batches, storedRecords, losses, refusals, audits, configurationAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM endpoint_log_stream_batches),
		(SELECT count(*) FROM endpoint_log_stream_records),
		(SELECT count(*) FROM endpoint_log_stream_loss_intervals),
		(SELECT count(*) FROM endpoint_log_stream_refused_receipts),
		(SELECT count(*) FROM endpoint_log_stream_audit_events),
		(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE event='configuration-set' AND prior_state='absent' AND new_state='enabled' AND configuration_expires_at > occurred_at AND configuration_expires_at - occurred_at = interval '1 hour')`).Scan(&batches, &storedRecords, &losses, &refusals, &audits, &configurationAudits); err != nil {
		t.Fatalf("read stored effects: %v", err)
	}
	if batches != 1 || storedRecords != 1 || losses != 0 || refusals != 1 || audits != 3 || configurationAudits != 1 {
		t.Fatalf("stored effects batches=%d records=%d losses=%d refusals=%d audits=%d configurationAudits=%d", batches, storedRecords, losses, refusals, audits, configurationAudits)
	}
}

func TestPostgresRepositoryOwnerConfigurationVirtualReadAndRevisionZeroCreate(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	_, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)

	virtual, err := service.OwnerConfiguration(ctx, owner, deviceID)
	if err != nil {
		t.Fatalf("virtual OwnerConfiguration() error = %v", err)
	}
	if virtual.State != "disabled" || virtual.Revision != 0 || virtual.DeviceID != deviceID || !virtual.IssuedAt.IsZero() || !virtual.ExpiresAt.IsZero() {
		t.Fatalf("virtual OwnerConfiguration() = %+v, want disabled revision 0", virtual)
	}

	persisted, err := service.ConfigureResult(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", ExpectedRevision: 0, ExpiresInSeconds: 60})
	if err != nil {
		t.Fatalf("revision-zero ConfigureResult() error = %v", err)
	}
	if persisted.Revision != 1 || persisted.State != "enabled" || !persisted.ExpiresAt.After(persisted.IssuedAt) || persisted.ExpiresAt.Sub(persisted.IssuedAt) != time.Minute {
		t.Fatalf("revision-zero persisted configuration = %+v", persisted)
	}
	readBack, err := service.OwnerConfiguration(ctx, owner, deviceID)
	if err != nil {
		t.Fatalf("persisted OwnerConfiguration() error = %v", err)
	}
	if readBack.Revision != 1 || readBack.State != "enabled" || !readBack.IssuedAt.Equal(persisted.IssuedAt) || !readBack.ExpiresAt.Equal(persisted.ExpiresAt) {
		t.Fatalf("persisted OwnerConfiguration() = %+v, want %+v", readBack, persisted)
	}
}

func TestPostgresRepositoryConcurrentSameRevisionHasOneWinner(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	firstOwner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	secondOwner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	_, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)

	type outcome struct {
		configuration Configuration
		err           error
	}
	outcomes := make(chan outcome, 2)
	for _, owner := range []auth.Session{firstOwner, secondOwner} {
		go func(owner auth.Session) {
			configuration, err := service.ConfigureResult(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", ExpectedRevision: 0, ExpiresInSeconds: 60})
			outcomes <- outcome{configuration: configuration, err: err}
		}(owner)
	}
	winners := 0
	conflicts := 0
	for range 2 {
		result := <-outcomes
		switch {
		case result.err == nil && result.configuration.Revision == 1:
			winners++
		case errors.Is(result.err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("concurrent ConfigureResult() = %+v, want one revision-1 winner and one conflict", result)
		}
	}
	if winners != 1 || conflicts != 1 {
		t.Fatalf("concurrent same-revision outcomes winners=%d conflicts=%d, want 1/1", winners, conflicts)
	}
	var revisions, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT revision FROM endpoint_log_stream_configurations WHERE device_id=$1),
		(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1 AND event='configuration-set')`, deviceID).Scan(&revisions, &audits); err != nil {
		t.Fatalf("read concurrent configuration effects: %v", err)
	}
	if revisions != 1 || audits != 1 {
		t.Fatalf("concurrent configuration effects revision=%d audits=%d, want 1/1", revisions, audits)
	}
}

func TestPostgresRepositoryStaleEnableAfterDisableAndLostResponseDoNotMutate(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	_, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)

	enabled, err := service.ConfigureResult(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", ExpectedRevision: 0, ExpiresInSeconds: 60})
	if err != nil {
		t.Fatalf("initial enable ConfigureResult() error = %v", err)
	}
	disabled, err := service.ConfigureResult(ctx, owner, Configuration{DeviceID: deviceID, State: "disabled", RetentionClass: "diagnostic", ExpectedRevision: enabled.Revision, ExpiresInSeconds: 120})
	if err != nil {
		t.Fatalf("disable ConfigureResult() error = %v", err)
	}
	if disabled.Revision != 2 {
		t.Fatalf("disable revision=%d, want 2", disabled.Revision)
	}
	stale, err := service.ConfigureResult(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", ExpectedRevision: enabled.Revision, ExpiresInSeconds: 60})
	if !errors.Is(err, ErrConflict) || stale != (Configuration{}) {
		t.Fatalf("stale enable result=%+v error=%v, want empty conflict", stale, err)
	}
	retry, err := service.ConfigureResult(ctx, owner, Configuration{DeviceID: deviceID, State: "disabled", RetentionClass: "diagnostic", ExpectedRevision: enabled.Revision, ExpiresInSeconds: 120})
	if !errors.Is(err, ErrConflict) || retry != (Configuration{}) {
		t.Fatalf("lost-response retry result=%+v error=%v, want empty conflict", retry, err)
	}
	readBack, err := service.OwnerConfiguration(ctx, owner, deviceID)
	if err != nil {
		t.Fatalf("read after stale requests error = %v", err)
	}
	if readBack.State != "disabled" || readBack.Revision != disabled.Revision || !readBack.ExpiresAt.Equal(disabled.ExpiresAt) {
		t.Fatalf("read after stale requests = %+v, want unchanged %+v", readBack, disabled)
	}
	var audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1 AND event='configuration-set'`, deviceID).Scan(&audits); err != nil {
		t.Fatalf("read stale request audits: %v", err)
	}
	if audits != 2 {
		t.Fatalf("stale requests wrote %d audits, want 2", audits)
	}
}

func TestPostgresRepositoryConflictDoesNotChangeExpiryOrAudit(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	_, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	created, err := service.ConfigureResult(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", ExpectedRevision: 0, ExpiresInSeconds: 30})
	if err != nil {
		t.Fatalf("create configuration error = %v", err)
	}
	var beforeExpires time.Time
	var beforeAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT expires_at FROM endpoint_log_stream_configurations WHERE device_id=$1`, deviceID).Scan(&beforeExpires); err != nil {
		t.Fatalf("read initial expiry: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1 AND event='configuration-set'`, deviceID).Scan(&beforeAudits); err != nil {
		t.Fatalf("read initial audits: %v", err)
	}
	if _, err := repository.SetConfigurationResult(ctx, owner, Configuration{DeviceID: deviceID, State: "disabled", RetentionClass: "diagnostic", ExpectedRevision: 0, ExpiresInSeconds: 86400}, Audit{ActorID: owner.UserID, Action: "endpoint-log-stream-configured", At: time.Now().UTC()}); !errors.Is(err, ErrConflict) {
		t.Fatalf("repository stale SetConfigurationResult() error = %v, want %v", err, ErrConflict)
	}
	var afterState string
	var afterRevision int64
	var afterExpires time.Time
	var afterAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state,revision,expires_at FROM endpoint_log_stream_configurations WHERE device_id=$1`, deviceID).Scan(&afterState, &afterRevision, &afterExpires); err != nil {
		t.Fatalf("read stale configuration effects: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1 AND event='configuration-set'`, deviceID).Scan(&afterAudits); err != nil {
		t.Fatalf("read stale audit effects: %v", err)
	}
	if afterState != "enabled" || afterRevision != created.Revision || !afterExpires.Equal(beforeExpires) || afterAudits != beforeAudits {
		t.Fatalf("stale repository effects state=%q revision=%d expiry=%s audits=%d, want enabled/%d/%s/%d", afterState, afterRevision, afterExpires, afterAudits, created.Revision, beforeExpires, beforeAudits)
	}
}

func TestPostgresRepositoryResolveReportsAbsentAndInactiveCustodyAsAuthorityLoss(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		update string
	}{
		{name: "absent session", update: ""},
		{name: "revoked session", update: "UPDATE device_sessions SET status='revoked', revoked_at=clock_timestamp() WHERE device_id=$1"},
		{name: "revoked key", update: "UPDATE device_keys SET status='revoked', revoked_at=clock_timestamp() WHERE device_id=$1"},
		{name: "revoked device", update: "UPDATE managed_endpoints SET status='revoked', revoked_at=clock_timestamp() WHERE id=$1"},
		{name: "expired session", update: "UPDATE device_sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE device_id=$1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := startEndpointLogStreamSchema(t)
			ctx := context.Background()
			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("generate signing key: %v", err)
			}
			tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
			repository := NewPostgresRepository(harness.ApplicationPool())
			if test.update == "" {
				missing := sha256.Sum256([]byte("missing endpoint-log session"))
				if _, err := repository.Resolve(ctx, missing[:]); !errors.Is(err, ErrAuthority) {
					t.Fatalf("absent Resolve() error = %v, want %v", err, ErrAuthority)
				}
				return
			}
			if _, err := harness.ApplicationPool().Exec(ctx, test.update, deviceID); err != nil {
				t.Fatalf("mutate custody: %v", err)
			}
			if _, err := repository.Resolve(ctx, tokenDigest); !errors.Is(err, ErrAuthority) {
				t.Fatalf("inactive Resolve() error = %v, want %v", err, ErrAuthority)
			}
		})
	}
}

func TestPostgresRepositoryRechecksCustodyAndConsentAtCommit(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		update string
		want   error
	}{
		{name: "session revoked between resolve and commit", update: "UPDATE device_sessions SET status='revoked', revoked_at=clock_timestamp() WHERE device_id=$1", want: ErrAuthority},
		{name: "key revoked between resolve and commit", update: "UPDATE device_keys SET status='revoked', revoked_at=clock_timestamp() WHERE device_id=$1", want: ErrAuthority},
		{name: "device revoked between resolve and commit", update: "UPDATE managed_endpoints SET status='revoked', revoked_at=clock_timestamp() WHERE id=$1", want: ErrAuthority},
		{name: "configuration disabled between resolve and commit", update: "UPDATE endpoint_log_stream_configurations SET state='disabled' WHERE device_id=$1", want: ErrRefused},
		{name: "configuration expired between resolve and commit", update: "UPDATE endpoint_log_stream_configurations SET expires_at=clock_timestamp()-interval '1 second' WHERE device_id=$1", want: ErrRefused},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := startEndpointLogStreamSchema(t)
			ctx := context.Background()
			owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("generate signing key: %v", err)
			}
			tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
			repository := NewPostgresRepository(harness.ApplicationPool())
			service := New(repository, P1363Verifier{}, repository)
			now := time.Now().UTC().Truncate(time.Microsecond)
			service.now = func() time.Time { return now }
			if err := service.Configure(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Fatalf("Configure() error = %v", err)
			}
			verifier := mutatingVerifier{mutate: func(ctx context.Context) error {
				_, err := harness.ApplicationPool().Exec(ctx, test.update, deviceID)
				return err
			}}
			service = New(repository, verifier, repository)
			if _, _, err := service.Accept(ctx, tokenDigest, signedEndpointLogBatch(t, privateKey)); !errors.Is(err, test.want) {
				t.Fatalf("commit recheck Accept() error = %v, want %v", err, test.want)
			}
			var batches, records, losses, refusals, payloadBytes, batchCount int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
				(SELECT count(*) FROM endpoint_log_stream_batches),
				(SELECT count(*) FROM endpoint_log_stream_records),
				(SELECT count(*) FROM endpoint_log_stream_loss_intervals),
				(SELECT count(*) FROM endpoint_log_stream_refused_receipts),
				(SELECT payload_bytes FROM endpoint_log_stream_usage),
				(SELECT batch_count FROM endpoint_log_stream_usage)`).Scan(&batches, &records, &losses, &refusals, &payloadBytes, &batchCount); err != nil {
				t.Fatalf("read commit recheck effects: %v", err)
			}
			if batches != 0 || records != 0 || losses != 0 || refusals != 0 || payloadBytes != 0 || batchCount != 0 {
				t.Fatalf("commit recheck effects batches=%d records=%d losses=%d refusals=%d bytes=%d count=%d", batches, records, losses, refusals, payloadBytes, batchCount)
			}
		})
	}
}

func TestPostgresRepositoryAcceptRollsBackBatchRecordsLossUsageReceiptAndAuditTogether(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	now := time.Now().UTC().Truncate(time.Microsecond)
	service.now = func() time.Time { return now }
	if err := service.Configure(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("Configure() error = %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, "REVOKE INSERT ON endpoint_log_stream_audit_events FROM brewmdm_app"); err != nil {
		t.Fatalf("revoke batch audit insert: %v", err)
	}
	if _, _, err := service.Accept(ctx, tokenDigest, signedEndpointLogBatchWithLoss(t, privateKey)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure Accept() error = %v, want %v", err, ErrUnavailable)
	}
	var batches, records, losses, refusals, batchAudits int
	var payloadBytes, batchCount int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM endpoint_log_stream_batches),
		(SELECT count(*) FROM endpoint_log_stream_records),
		(SELECT count(*) FROM endpoint_log_stream_loss_intervals),
		(SELECT count(*) FROM endpoint_log_stream_refused_receipts),
		(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE event='batch-accepted'),
		(SELECT payload_bytes FROM endpoint_log_stream_usage),
		(SELECT batch_count FROM endpoint_log_stream_usage)`).Scan(&batches, &records, &losses, &refusals, &batchAudits, &payloadBytes, &batchCount); err != nil {
		t.Fatalf("read rolled-back batch effects: %v", err)
	}
	if batches != 0 || records != 0 || losses != 0 || refusals != 0 || batchAudits != 0 || payloadBytes != 0 || batchCount != 0 {
		t.Fatalf("rolled-back batch effects batches=%d records=%d losses=%d refusals=%d audits=%d bytes=%d count=%d", batches, records, losses, refusals, batchAudits, payloadBytes, batchCount)
	}
}

func TestPostgresRepositoryConfigureRollsBackWhenAuditInsertFails(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	_, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	if _, err := harness.MigrationPool().Exec(ctx, "REVOKE INSERT ON endpoint_log_stream_audit_events FROM brewmdm_app"); err != nil {
		t.Fatalf("revoke configuration audit insert: %v", err)
	}
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := service.Configure(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure Configure() error = %v, want %v", err, ErrUnavailable)
	}
	var configurations, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM endpoint_log_stream_configurations),
		(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE event='configuration-set')`).Scan(&configurations, &audits); err != nil {
		t.Fatalf("read rolled-back configuration effects: %v", err)
	}
	if configurations != 0 || audits != 0 {
		t.Fatalf("rolled-back configuration effects configurations=%d audits=%d", configurations, audits)
	}
}

func TestPostgresRepositoryQueryReturnsUnavailableAndRollsBackAuditOnAuditFailure(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	now := time.Now().UTC().Truncate(time.Microsecond)
	service.now = func() time.Time { return now }
	if err := service.Configure(ctx, owner, Configuration{DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("Configure() error = %v", err)
	}
	if _, _, err := service.Accept(ctx, tokenDigest, signedEndpointLogBatch(t, privateKey)); err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, "REVOKE INSERT ON endpoint_log_stream_audit_events FROM brewmdm_app"); err != nil {
		t.Fatalf("revoke query audit insert: %v", err)
	}
	result, err := service.Query(ctx, owner, Query{DeviceID: deviceID, From: time.Unix(0, 0), To: time.Unix(2, 0)})
	if !errors.Is(err, ErrUnavailable) || len(result.Records) != 0 || result.Truncated {
		t.Fatalf("audit failure Query() result=%+v error=%v, want unavailable and empty result", result, err)
	}
	var batches, records, queryAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM endpoint_log_stream_batches),
		(SELECT count(*) FROM endpoint_log_stream_records),
		(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE event='records-queried')`).Scan(&batches, &records, &queryAudits); err != nil {
		t.Fatalf("read query failure effects: %v", err)
	}
	if batches != 1 || records != 1 || queryAudits != 0 {
		t.Fatalf("query failure effects batches=%d records=%d queryAudits=%d", batches, records, queryAudits)
	}
}

func TestPostgresRepositoryQueryDisclosesTheBoundedResultBoundary(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	now := time.Now().UTC().Truncate(time.Microsecond)
	service.now = func() time.Time { return now }
	configuration := Configuration{
		DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := service.Configure(ctx, owner, configuration); err != nil {
		t.Fatalf("Configure() error = %v", err)
	}
	if _, _, err := service.Accept(ctx, tokenDigest, signedEndpointLogBatch(t, privateKey)); err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO endpoint_log_stream_records(batch_id,instance_id,device_id,occurred_at,component,event,stage,cause,disposition)
		SELECT batch.id,batch.instance_id,batch.device_id,to_timestamp(gs::double precision / 1000000000.0),'daemon','daemon-started',NULL,NULL,NULL
		FROM endpoint_log_stream_batches AS batch CROSS JOIN generate_series(1,1000) AS gs
		WHERE batch.device_id=$1`, deviceID); err != nil {
		t.Fatalf("insert boundary records: %v", err)
	}
	result, err := service.Query(ctx, owner, Query{DeviceID: deviceID, From: time.Unix(0, 0), To: time.Unix(2, 0)})
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	if len(result.Records) != endpointLogQueryMaximumRecords || !result.Truncated {
		t.Fatalf("Query() result records=%d truncated=%v, want %d and true", len(result.Records), result.Truncated, endpointLogQueryMaximumRecords)
	}
}

func TestPostgresRepositoryMaintainsUsageAcrossReplayRefusalAndDeletion(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	now := time.Now().UTC().Truncate(time.Microsecond)
	service.now = func() time.Time { return now }
	if err := service.Configure(ctx, owner, Configuration{
		DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Configure() error = %v", err)
	}

	acceptedRaw := signedEndpointLogBatch(t, privateKey)
	setInstanceLimits(repository, int64(len(acceptedRaw)), 2)
	accepted, replayed, err := service.Accept(ctx, tokenDigest, acceptedRaw)
	if err != nil || replayed || accepted.Disposition != "accepted" {
		t.Fatalf("initial Accept() = receipt %+v replayed=%v error=%v", accepted, replayed, err)
	}
	if _, replayed, err := service.Accept(ctx, tokenDigest, acceptedRaw); err != nil || !replayed {
		t.Fatalf("replay Accept() replayed=%v error=%v, want replayed", replayed, err)
	}

	refusedRaw := signedEndpointLogBatchWithID(t, privateKey, uuid.NewString())
	refused, replayed, err := service.Accept(ctx, tokenDigest, refusedRaw)
	if err != nil || replayed || refused.Disposition != "refused" {
		t.Fatalf("quota Accept() = receipt %+v replayed=%v error=%v", refused, replayed, err)
	}

	var payloadBytes, batchCount int64
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT payload_bytes, batch_count
		FROM endpoint_log_stream_usage
		WHERE instance_id = (SELECT instance_id FROM brewmdm_instance_identity WHERE singleton)`).
		Scan(&payloadBytes, &batchCount); err != nil {
		t.Fatalf("read usage after replay/refusal: %v", err)
	}
	if payloadBytes != int64(len(acceptedRaw)) || batchCount != 1 {
		t.Fatalf("usage after replay/refusal bytes=%d batches=%d, want bytes=%d batches=1", payloadBytes, batchCount, len(acceptedRaw))
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM endpoint_log_stream_batches WHERE batch_id = $1`, uuid.MustParse(accepted.BatchID)); err != nil {
		t.Fatalf("delete retained batch: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT payload_bytes, batch_count
		FROM endpoint_log_stream_usage
		WHERE instance_id = (SELECT instance_id FROM brewmdm_instance_identity WHERE singleton)`).
		Scan(&payloadBytes, &batchCount); err != nil {
		t.Fatalf("read usage after deletion: %v", err)
	}
	if payloadBytes != 0 || batchCount != 0 {
		t.Fatalf("usage after deletion bytes=%d batches=%d, want 0/0", payloadBytes, batchCount)
	}
}

func TestPostgresRepositorySerializesConcurrentQuotaAdmissions(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	now := time.Now().UTC().Truncate(time.Microsecond)
	service.now = func() time.Time { return now }
	if err := service.Configure(ctx, owner, Configuration{
		DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Configure() error = %v", err)
	}
	firstRaw := signedEndpointLogBatchWithID(t, privateKey, uuid.NewString())
	secondRaw := signedEndpointLogBatchWithID(t, privateKey, uuid.NewString())
	if len(firstRaw) != len(secondRaw) {
		t.Fatalf("concurrent fixtures differ in size: %d vs %d", len(firstRaw), len(secondRaw))
	}
	setInstanceLimits(repository, int64(len(firstRaw)), 2)

	type outcome struct {
		receipt  Receipt
		replayed bool
		err      error
	}
	outcomes := make(chan outcome, 2)
	for _, raw := range [][]byte{firstRaw, secondRaw} {
		go func(raw []byte) {
			receipt, replayed, err := service.Accept(ctx, tokenDigest, raw)
			outcomes <- outcome{receipt: receipt, replayed: replayed, err: err}
		}(raw)
	}
	var accepted, refused int
	for range 2 {
		result := <-outcomes
		if result.err != nil || result.replayed {
			t.Fatalf("concurrent Accept() = receipt %+v replayed=%v error=%v", result.receipt, result.replayed, result.err)
		}
		switch result.receipt.Disposition {
		case "accepted":
			accepted++
		case "refused":
			refused++
		default:
			t.Fatalf("concurrent Accept() disposition = %q", result.receipt.Disposition)
		}
	}
	if accepted != 1 || refused != 1 {
		t.Fatalf("concurrent quota outcomes accepted=%d refused=%d, want 1/1", accepted, refused)
	}
	var payloadBytes, batchCount int64
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT payload_bytes, batch_count
		FROM endpoint_log_stream_usage
		WHERE instance_id = (SELECT instance_id FROM brewmdm_instance_identity WHERE singleton)`).
		Scan(&payloadBytes, &batchCount); err != nil {
		t.Fatalf("read concurrent usage: %v", err)
	}
	if payloadBytes != int64(len(firstRaw)) || batchCount != 1 {
		t.Fatalf("concurrent usage bytes=%d batches=%d, want bytes=%d batches=1", payloadBytes, batchCount, len(firstRaw))
	}
}

func TestPostgresRepositoryBoundsConcurrentQuotaRefusalIdentities(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogStreamSchema(t)
	ctx := context.Background()
	owner := seedEndpointLogOwner(ctx, t, harness, authz.Owner)
	repository := NewPostgresRepository(harness.ApplicationPool())
	service := New(repository, P1363Verifier{}, repository)
	now := time.Now().UTC().Truncate(time.Microsecond)
	service.now = func() time.Time { return now }

	const refusalIdentityCeiling int64 = 4
	const contenders = 24
	type fixture struct {
		privateKey  *ecdsa.PrivateKey
		tokenDigest []byte
		deviceID    string
		raw         []byte
	}
	fixtures := make([]fixture, contenders)
	for i := range fixtures {
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate signing key %d: %v", i, err)
		}
		tokenDigest, deviceID := seedEndpointLogDevice(ctx, t, harness, privateKey)
		if err := service.Configure(ctx, owner, Configuration{
			DeviceID: deviceID, State: "enabled", RetentionClass: "diagnostic",
			IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("Configure() device %s error = %v", deviceID, err)
		}
		fixtures[i] = fixture{
			privateKey:  privateKey,
			tokenDigest: tokenDigest,
			deviceID:    deviceID,
			raw:         signedEndpointLogBatchWithID(t, privateKey, uuid.NewString()),
		}
	}
	var instanceID string
	for i, fixture := range fixtures {
		custody, err := repository.Resolve(ctx, fixture.tokenDigest)
		if err != nil {
			t.Fatalf("Resolve() fixture %d error = %v", i, err)
		}
		if custody.DeviceID != fixture.deviceID || custody.InstanceID == "" || len(custody.PublicKey) == 0 {
			t.Fatalf("Resolve() fixture %d custody = %+v, want active independent authority", i, custody)
		}
		if i == 0 {
			instanceID = custody.InstanceID
		} else if custody.InstanceID != instanceID {
			t.Fatalf("Resolve() fixture %d instance = %s, want shared instance %s", i, custody.InstanceID, instanceID)
		}
		configuration, err := repository.Configuration(ctx, fixture.deviceID)
		if err != nil {
			t.Fatalf("Configuration() fixture %d error = %v", i, err)
		}
		if configuration.State != "enabled" || configuration.RetentionClass != "diagnostic" {
			t.Fatalf("Configuration() fixture %d = %+v, want enabled diagnostic", i, configuration)
		}
	}
	const storageLimit = 4 << 20
	setInstanceLimits(repository, storageLimit, refusalIdentityCeiling)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_log_stream_batches(
		id,instance_id,device_id,batch_id,first_sequence,last_sequence,record_count,payload,
		batch_sha256,payload_sha256,loss_ledger_sha256,signature,retention_class,received_at,receipt_id
	) VALUES(
		$1,(SELECT instance_id FROM brewmdm_instance_identity WHERE singleton),$2,$3,1,1,1,$4,
		decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),
		decode(repeat('00',64),'hex'),'diagnostic',clock_timestamp(),$5
	)`, uuid.New(), fixtures[0].deviceID, uuid.New(), make([]byte, storageLimit), uuid.New()); err != nil {
		t.Fatalf("seed accepted quota usage: %v", err)
	}
	var usageBefore, countBefore int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT payload_bytes,batch_count FROM endpoint_log_stream_usage WHERE instance_id=$1`, instanceID).Scan(&usageBefore, &countBefore); err != nil {
		t.Fatalf("read accepted usage before refusals: %v", err)
	}
	if usageBefore != storageLimit || countBefore != 1 {
		t.Fatalf("accepted usage before refusals bytes=%d batches=%d, want %d/1", usageBefore, countBefore, storageLimit)
	}

	type outcome struct {
		fixture  fixture
		receipt  Receipt
		replayed bool
		err      error
	}
	outcomes := make(chan outcome, contenders)
	start := make(chan struct{})
	for _, deviceFixture := range fixtures {
		go func(deviceFixture fixture) {
			<-start
			receipt, replayed, err := service.Accept(ctx, deviceFixture.tokenDigest, deviceFixture.raw)
			outcomes <- outcome{fixture: deviceFixture, receipt: receipt, replayed: replayed, err: err}
		}(deviceFixture)
	}
	close(start)
	var refused, unavailable int
	var persisted outcome
	for range contenders {
		outcome := <-outcomes
		switch {
		case outcome.err == nil && !outcome.replayed && outcome.receipt.Disposition == "refused":
			refused++
			persisted = outcome
		case errors.Is(outcome.err, ErrUnavailable):
			unavailable++
		default:
			t.Fatalf("concurrent quota refusal = receipt %+v replayed=%v error=%v", outcome.receipt, outcome.replayed, outcome.err)
		}
	}
	if refused != int(refusalIdentityCeiling) || unavailable != contenders-int(refusalIdentityCeiling) {
		t.Fatalf("concurrent quota refusal identities refused=%d unavailable=%d, want %d/%d", refused, unavailable, refusalIdentityCeiling, contenders-int(refusalIdentityCeiling))
	}

	replayed, wasReplayed, err := service.Accept(ctx, persisted.fixture.tokenDigest, persisted.fixture.raw)
	if err != nil || wasReplayed || replayed.Disposition != "refused" || replayed.StreamReceiptID != persisted.receipt.StreamReceiptID || !replayed.ReceivedAt.Equal(persisted.receipt.ReceivedAt) {
		t.Fatalf("full-ceiling refusal replay = receipt %+v replayed=%v error=%v, want original stable refusal", replayed, wasReplayed, err)
	}
	altered := append(append([]byte(nil), persisted.fixture.raw...), '\n')
	if _, _, err := service.Accept(ctx, persisted.fixture.tokenDigest, altered); !errors.Is(err, ErrRefused) {
		t.Fatalf("altered full-ceiling refusal replay error=%v, want %v", err, ErrRefused)
	}

	var refusalRows, refusalDevices, acceptedRows int64
	var usageAfter, countAfter int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM endpoint_log_stream_refused_receipts WHERE instance_id=$1),
		(SELECT count(DISTINCT device_id) FROM endpoint_log_stream_refused_receipts WHERE instance_id=$1),
		(SELECT count(*) FROM endpoint_log_stream_batches WHERE instance_id=$1),
		(SELECT payload_bytes FROM endpoint_log_stream_usage WHERE instance_id=$1),
		(SELECT batch_count FROM endpoint_log_stream_usage WHERE instance_id=$1)`, instanceID).Scan(&refusalRows, &refusalDevices, &acceptedRows, &usageAfter, &countAfter); err != nil {
		t.Fatalf("read bounded refusal effects: %v", err)
	}
	if refusalRows != refusalIdentityCeiling || refusalDevices != refusalIdentityCeiling || acceptedRows != 1 || usageAfter != usageBefore || countAfter != countBefore {
		t.Fatalf("bounded refusal effects refusals=%d refusalDevices=%d accepted=%d usage=%d/%d, want %d/%d/1/%d/%d", refusalRows, refusalDevices, acceptedRows, usageAfter, countAfter, refusalIdentityCeiling, refusalIdentityCeiling, usageBefore, countBefore)
	}
}

func TestFreshOwnerUsesDatabaseClockAndRefusesClockLookupFailure(t *testing.T) {
	ctx := context.Background()
	actor := uuid.New()
	sessionID := uuid.New()
	deviceID := uuid.NewString()
	databaseNow := time.Date(2040, time.January, 2, 3, 4, 5, 6, time.UTC)
	tx := &freshOwnerProbeTx{databaseNow: databaseNow, expectedActor: actor}
	got, err := freshOwner(ctx, tx, auth.Session{ID: sessionID.String(), UserID: actor.String(), Scope: auth.GeneralSession}, authz.DiagnosticsManage, deviceID)
	if err != nil || got != actor {
		t.Fatalf("freshOwner() = actor=%s error=%v, want actor=%s", got, err, actor)
	}
	if !tx.databaseQuerySeen {
		t.Fatal("freshOwner() did not read the database clock")
	}
	if !tx.identityRead {
		t.Fatal("freshOwner() did not read the identity that proved the session")
	}

	// The session ends exactly at the database's now, far ahead of this
	// process's clock, so only the database clock can refuse it.
	ended := &freshOwnerProbeTx{databaseNow: databaseNow, expectedActor: actor, ended: true}
	if _, err := freshOwner(ctx, ended, auth.Session{ID: sessionID.String(), UserID: actor.String(), Scope: auth.GeneralSession}, authz.DiagnosticsManage, deviceID); !errors.Is(err, ErrRefused) {
		t.Fatalf("freshOwner() on a session ended by the database clock = %v, want %v", err, ErrRefused)
	}

	lookupFailure := &freshOwnerProbeTx{databaseNowErr: errors.New("database clock unavailable"), expectedActor: actor}
	if _, err := freshOwner(ctx, lookupFailure, auth.Session{ID: sessionID.String(), UserID: actor.String(), Scope: auth.GeneralSession}, authz.DiagnosticsManage, deviceID); !errors.Is(err, ErrRefused) {
		t.Fatalf("freshOwner() with clock lookup failure = %v, want %v", err, ErrRefused)
	}
	for _, tc := range []struct {
		name, query string
		args        []any
		dest        []any
	}{
		{"unknown SQL", "SELECT id FROM users WHERE id=$1 FOR SHARE", []any{actor}, []any{new(uuid.UUID)}},
		{"missing argument", "SELECT id FROM users WHERE id=$1 FOR UPDATE", nil, []any{new(uuid.UUID)}},
		{"extra argument", "SELECT id FROM users WHERE id=$1 FOR UPDATE", []any{actor, sessionID}, []any{new(uuid.UUID)}},
		{"wrong argument type", "SELECT id FROM users WHERE id=$1 FOR UPDATE", []any{actor.String()}, []any{new(uuid.UUID)}},
		{"zero actor", "SELECT id FROM users WHERE id=$1 FOR UPDATE", []any{uuid.Nil}, []any{new(uuid.UUID)}},
		{"different actor", "SELECT id FROM users WHERE id=$1 FOR UPDATE", []any{uuid.New()}, []any{new(uuid.UUID)}},
		{"missing destination", "SELECT id FROM users WHERE id=$1 FOR UPDATE", []any{actor}, nil},
		{"extra destination", "SELECT id FROM users WHERE id=$1 FOR UPDATE", []any{actor}, []any{new(uuid.UUID), new(uuid.UUID)}},
		{"wrong destination type", "SELECT id FROM users WHERE id=$1 FOR UPDATE", []any{actor}, []any{new(string)}},
		{"nil destination", "SELECT id FROM users WHERE id=$1 FOR UPDATE", []any{actor}, []any{(*uuid.UUID)(nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tx.QueryRow(ctx, tc.query, tc.args...).Scan(tc.dest...); err == nil {
				t.Fatal("malformed user lock admitted by explicit probe")
			}
		})
	}
}

type freshOwnerProbeTx struct {
	pgx.Tx
	expectedActor     uuid.UUID
	databaseNow       time.Time
	databaseNowErr    error
	databaseQuerySeen bool
	identityRead      bool
	ended             bool
}

func (tx *freshOwnerProbeTx) Query(_ context.Context, query string, args ...any) (pgx.Rows, error) {
	// All session queries carry the persisted session and actor IDs first.
	if len(args) != 2 {
		return nil, errors.New("principal argument count mismatch")
	}
	for _, arg := range args {
		id, ok := arg.(uuid.UUID)
		if !ok || id == uuid.Nil {
			return nil, errors.New("session argument type or value mismatch")
		}
	}
	if !strings.Contains(query, "SELECT a.id, a.role, a.limited, a.custom_role_id,") ||
		!strings.Contains(query, "session.idle_expires_at, session.absolute_expires_at") {
		return nil, errors.New("unknown authorization query")
	}
	return &freshOwnerProbeRows{scan: func(dest ...any) error {
		if len(dest) != 11 {
			return errors.New("principal destination count mismatch")
		}
		assignment, assignmentOK := dest[0].(*uuid.UUID)
		role, roleOK := dest[1].(*authz.Role)
		limited, limitedOK := dest[2].(*bool)
		customID, customOK := dest[3].(*uuid.NullUUID)
		revision, revisionOK := dest[4].(*int64)
		retired, retiredOK := dest[5].(*bool)
		capabilities, capabilitiesOK := dest[6].(*[]string)
		if !assignmentOK || !roleOK || !limitedOK || !customOK || !revisionOK || !retiredOK || !capabilitiesOK {
			return errors.New("assignment destination type mismatch")
		}
		idle, idleOK := dest[7].(*pgtype.Timestamptz)
		absolute, absoluteOK := dest[8].(*pgtype.Timestamptz)
		createdAt, createdOK := dest[9].(*pgtype.Timestamptz)
		lastSeenAt, lastSeenOK := dest[10].(*pgtype.Timestamptz)
		if !idleOK || !absoluteOK || !createdOK || !lastSeenOK {
			return errors.New("principal destination type mismatch")
		}
		*assignment, *role, *limited = uuid.New(), authz.Owner, false
		*customID, *revision, *retired, *capabilities = uuid.NullUUID{}, 0, false, []string{}
		end := tx.databaseNow.Add(time.Hour)
		if tx.ended {
			end = tx.databaseNow
		}
		*idle = pgtype.Timestamptz{Time: end, Valid: true}
		*absolute = *idle
		*createdAt = pgtype.Timestamptz{Time: tx.databaseNow, Valid: true}
		*lastSeenAt = *createdAt
		return nil
	}}, nil
}

func (tx *freshOwnerProbeTx) QueryRow(_ context.Context, query string, args ...any) pgx.Row {
	if strings.Contains(query, "clock_timestamp()") {
		tx.databaseQuerySeen = true
		return freshOwnerProbeRow{scan: func(dest ...any) error {
			if tx.databaseNowErr != nil {
				return tx.databaseNowErr
			}
			if len(args) != 0 || len(dest) != 1 {
				return errors.New("database clock argument or destination count mismatch")
			}
			switch value := dest[0].(type) {
			case *pgtype.Timestamptz:
				*value = pgtype.Timestamptz{Time: tx.databaseNow, Valid: true}
			case *time.Time:
				*value = tx.databaseNow
			default:
				return errors.New("database clock destination type mismatch")
			}
			return nil
		}}
	}
	// The authority seam explicitly locks the user before any session query.
	// Admit only that exact SQL/actor/destination contract, never a generic
	// one-argument echo which could hide an authorization regression.
	if strings.Join(strings.Fields(query), " ") == "SELECT id FROM users WHERE id=$1 FOR UPDATE" {
		return freshOwnerProbeRow{scan: func(dest ...any) error {
			if len(args) != 1 || len(dest) != 1 {
				return errors.New("user lock argument or destination count mismatch")
			}
			actor, actorOK := args[0].(uuid.UUID)
			id, idOK := dest[0].(*uuid.UUID)
			if !actorOK || actor == uuid.Nil || actor != tx.expectedActor || !idOK || id == nil {
				return errors.New("user lock actor or destination mismatch")
			}
			*id = actor
			return nil
		}}
	}
	// All session queries carry the persisted session and actor IDs first.
	if len(args) < 2 {
		return freshOwnerProbeRow{scan: func(...any) error { return errors.New("session argument count mismatch") }}
	}
	for _, arg := range args[:2] {
		id, ok := arg.(uuid.UUID)
		if !ok || id == uuid.Nil {
			return freshOwnerProbeRow{scan: func(...any) error { return errors.New("session argument type or value mismatch") }}
		}
	}
	if !strings.Contains(query, "SELECT identity.id, session.fresh_at") {
		return freshOwnerProbeRow{scan: func(...any) error { return errors.New("unknown authorization query") }}
	}
	return freshOwnerProbeRow{scan: func(dest ...any) error {
		if len(args) != 2 || len(dest) != 2 {
			return errors.New("identity argument or destination count mismatch")
		}
		identityID, identityOK := dest[0].(*uuid.UUID)
		provedAt, provedOK := dest[1].(*time.Time)
		if !identityOK || !provedOK {
			return errors.New("identity destination type mismatch")
		}
		*identityID = uuid.New()
		*provedAt = tx.databaseNow.Add(-time.Second)
		tx.identityRead = true
		return nil
	}}
}

type freshOwnerProbeRows struct {
	pgx.Rows
	scan func(...any) error
	done bool
}

func (rows *freshOwnerProbeRows) Next() bool {
	if rows.done {
		return false
	}
	rows.done = true
	return true
}

func (rows *freshOwnerProbeRows) Scan(dest ...any) error { return rows.scan(dest...) }
func (rows *freshOwnerProbeRows) Err() error             { return nil }
func (rows *freshOwnerProbeRows) Close()                 {}

type freshOwnerProbeRow struct {
	scan func(...any) error
}

func (row freshOwnerProbeRow) Scan(dest ...any) error { return row.scan(dest...) }

type mutatingVerifier struct {
	mutate func(context.Context) error
}

func (v mutatingVerifier) Verify(ctx context.Context, _, _, _ []byte) error {
	return v.mutate(ctx)
}

func signedEndpointLogBatch(t *testing.T, key *ecdsa.PrivateKey) []byte {
	return signedEndpointLogBatchWithID(t, key, "00000000-0000-0000-0000-000000000001")
}

func signedEndpointLogBatchWithID(t *testing.T, key *ecdsa.PrivateKey, batchID string) []byte {
	t.Helper()
	var envelope contract.BatchEnvelopeV1
	if err := json.Unmarshal(validBatch(t), &envelope); err != nil {
		t.Fatalf("decode batch fixture: %v", err)
	}
	envelope.BatchID = batchID
	digest := sha256.Sum256(signedInput(envelope))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign batch: %v", err)
	}
	halfOrder := new(big.Int).Rsh(new(big.Int).Set(key.Curve.Params().N), 1)
	if s.Cmp(halfOrder) > 0 {
		s.Sub(key.Curve.Params().N, s)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	envelope.Signature.Value = base64.RawURLEncoding.EncodeToString(signature)
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("encode signed batch: %v", err)
	}
	return raw
}

func signedEndpointLogBatchWithLoss(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	var envelope contract.BatchEnvelopeV1
	if err := json.Unmarshal(validBatch(t), &envelope); err != nil {
		t.Fatalf("decode batch fixture: %v", err)
	}
	envelope.LossIntervals = []contract.LossIntervalV1{{FirstSequence: "2", LastSequence: "2", Severity: "error", Reason: "buffer-pressure"}}
	envelope.LossLedgerSHA256 = digest64(canonicalLoss(envelope.LossIntervals))
	digest := sha256.Sum256(signedInput(envelope))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign batch with loss interval: %v", err)
	}
	halfOrder := new(big.Int).Rsh(new(big.Int).Set(key.Curve.Params().N), 1)
	if s.Cmp(halfOrder) > 0 {
		s.Sub(key.Curve.Params().N, s)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	envelope.Signature.Value = base64.RawURLEncoding.EncodeToString(signature)
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("encode signed batch with loss interval: %v", err)
	}
	return raw
}

func seedEndpointLogDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, key *ecdsa.PrivateKey) ([]byte, string) {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	ecdhKey, err := key.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("convert public key: %v", err)
	}
	publicKey := ecdhKey.Bytes()
	tokenDigest := sha256.Sum256([]byte("endpoint-log-session-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$2,'test','active',clock_timestamp(),gen_random_uuid(),'macos','/opt/homebrew')`, deviceID, "endpoint log "+deviceID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, deviceID, publicKey); err != nil {
		t.Fatalf("seed device key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, challengeID, deviceID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatalf("seed challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, deviceID, keyID, challengeID, tokenDigest[:]); err != nil {
		t.Fatalf("seed device session: %v", err)
	}
	return tokenDigest[:], deviceID
}

func seedEndpointLogOwner(ctx context.Context, t *testing.T, harness *testdb.Harness, role authz.Role) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("endpoint-log-browser-token-" + sessionID))
	csrf := sha256.Sum256([]byte("endpoint-log-browser-csrf-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s user: %v", role, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed %s session: %v", role, err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: auth.GeneralSession}
}

func startEndpointLogStreamSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}
