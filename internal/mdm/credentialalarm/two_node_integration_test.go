package credentialalarm_test

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type appleBusinessExpiry struct{ at time.Time }

func (s appleBusinessExpiry) CredentialStatus(context.Context) (applebusiness.CredentialStatus, error) {
	return applebusiness.CredentialStatus{ExpiresAt: s.at}, nil
}

func TestTwoNodesAlarmOncePerExpiringCredential(t *testing.T) {
	t.Parallel()
	expiry := time.Now().UTC().Add(10 * 24 * time.Hour).Truncate(time.Second)
	for name, tc := range map[string]struct {
		seed   func(context.Context, *testing.T, *pgxpool.Pool)
		report func(context.Context, *pgxpool.Pool, *notification.Service) (bool, error)
	}{
		"ADE token": {report: func(ctx context.Context, pool *pgxpool.Pool, service *notification.Service) (bool, error) {
			source := &tickSource{alarm: &ade.TokenExpiryAlarm{Version: uuid.NewString(), ServerUUID: sentinelUUID, ServerName: sentinelServer, AccountHint: sentinelHint, ExpiresAt: expiry, WindowDays: 30}}
			return credentialalarm.ReportADETokenExpiry(ctx, pool, source, service)
		}},
		"TLS chain": {report: func(ctx context.Context, pool *pgxpool.Pool, service *notification.Service) (bool, error) {
			return credentialalarm.ReportTLSChainExpiry(ctx, pool, &tlsTickSource{expiry: expiry}, service)
		}},
		"Apple Business key": {report: func(ctx context.Context, pool *pgxpool.Pool, service *notification.Service) (bool, error) {
			return credentialalarm.ReportAppleBusinessCredentialExpiry(ctx, pool, appleBusinessExpiry{expiry}, service)
		}},
		"Apps and Books token": {
			seed: func(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
				registerAppsBooksToken(ctx, t, pool, expiry)
			},
			report: func(ctx context.Context, pool *pgxpool.Pool, service *notification.Service) (bool, error) {
				return credentialalarm.ReportAppsBooksTokenExpiry(ctx, pool, service)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			h := startAlarmHarness(ctx, t)
			pool := h.ApplicationPool()
			if tc.seed != nil {
				tc.seed(ctx, t, pool)
			}
			raised := testdb.RaceTwoNodes(ctx, t, h, pool, "mdm_credential_expiry_alarms", func(ctx context.Context, _ int, pool *pgxpool.Pool) (bool, error) {
				service, err := notification.NewService(pool, unusedCipher{})
				if err != nil {
					return false, err
				}
				return tc.report(ctx, pool, service)
			})
			alarms := count(ctx, t, pool, `SELECT count(*) FROM mdm_credential_expiry_alarms`)
			notices := count(ctx, t, pool, `SELECT count(*) FROM notification_deliveries`)
			if raised[0] == raised[1] || alarms != 1 || notices != 1 {
				t.Fatalf("nodes that raised the alarm = %v, alarms = %d, notifications = %d, want one of each", raised, alarms, notices)
			}
		})
	}
}

// registerAppsBooksToken registers one location through the production setup,
// with a token that expires at expiry.
func registerAppsBooksToken(ctx context.Context, t *testing.T, pool *pgxpool.Pool, expiry time.Time) {
	t.Helper()
	var instance uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	serviceConfig, err := os.ReadFile("../appsbooks/testdata/service-config.json")
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"token":"` + appsBooksTokenMarker + `","expDate":"` + expiry.Format(time.RFC3339) + `"}`))
	apple := &appsBooksApple{t: t, serviceConfig: serviceConfig, locations: map[string]*appsBooksLocation{encoded: {uid: "two-node-library", expiry: expiry}}}
	setup, err := appsbooks.NewOwnerSetup(appsbooks.CustodyConfig{Enabled: true, Pool: pool, InstanceID: instance, Envelope: &appsBooksEnvelope{}, Verify: func(_ context.Context, _ []byte, unit appsbooks.Unit) (appsbooks.VerifiedLibrary, error) {
		return appsbooks.VerifiedLibrary{LibraryUID: unit.UID, MdmInfo: unit.MdmInfo, ExpiresAt: expiry}, nil
	}}, apple, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setup.Register(ctx, ownerSession(ctx, t, pool), appsbooks.RegistrationInput{ContentToken: []byte(encoded)}); err != nil {
		t.Fatal(err)
	}
}

func TestTwoNodesAlarmOnceForAnInstalledCertificate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAlarmHarness(ctx, t)
	pool := h.ApplicationPool()
	const channel = "two-node-certificate-channel"
	enrolment, report := uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation) VALUES($1,'macos','Mac','macOS',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa')`, []any{enrolment, channel}},
		{`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $1,$2,'{}',sha256('two-node expiry report'::bytea),authentication_generation FROM mdm_devices WHERE device_channel_id=$3`, []any{report, enrolment, channel}},
		{`INSERT INTO mdm_device_certificates(enrolment_id,source,item_key,state,issuer,serial_number,not_before,not_after,sha256_fingerprint,declaration_identifier,report_id,observed_at)
 VALUES($1,'declarative','expiring','parsed','synthetic issuer','01',clock_timestamp()-interval '90 days',clock_timestamp()+interval '10 days',$2,'synthetic profile',$3,clock_timestamp()-interval '1 day')`, []any{enrolment, strings.Repeat("a", 64), report}},
		{`INSERT INTO mdm_device_certificate_expiry_receipts(enrolment_id,source,item_key,receipt_id,observed_at,last_positive_receipt_id,last_positive_at)
 SELECT enrolment_id,source,item_key,$2::uuid,observed_at,$2::uuid,observed_at FROM mdm_device_certificates WHERE enrolment_id=$1`, []any{enrolment, uuid.New()}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	raised := testdb.RaceTwoNodes(ctx, t, h, pool, "mdm_device_certificate_expiry_alarms", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		service, err := notification.NewService(pool, unusedCipher{})
		if err != nil {
			return 0, err
		}
		return credentialalarm.ReportFleetCertificateExpiry(ctx, pool, runtimesettings.NewStore(pool, runtimesettings.Shipped), runtimesettings.CertificateExpiryThreshold, service)
	})
	if alarms := count(ctx, t, pool, `SELECT count(*) FROM mdm_device_certificate_expiry_alarms`); raised[0]+raised[1] != 1 || alarms != 1 {
		t.Fatalf("alarms by each node = %v, recorded = %d, want one in all", raised, alarms)
	}
}
