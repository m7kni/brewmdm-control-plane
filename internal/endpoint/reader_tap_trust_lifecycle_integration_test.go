package endpoint_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestReaderPairTapReportLifecycle(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "tap-report-lifecycle")
}

func proveTapReportLifecycle(t *testing.T, m *projectionMac) {
	t.Helper()
	ctx, pool := t.Context(), m.f.harness.ApplicationPool()
	c := mountTapTrustConsole(t, m)
	c.publish(t, defaultTapRemote)
	token := c.session(t, "tap-report-lifecycle", combinedCandidateSchema, combinedReaders)
	previous, standing := c.combined(t, token)
	previousRaw := tapReport(t, previous, standing, protocol.TapTrustApplicationReportV2StateVerified, standing.RepairRows())
	c.report(t, token, previousRaw, http.StatusOK, "committed")

	c.publish(t, movedTapRemote)
	bundle, standing := c.combined(t, token)
	const reports = 5
	var oldest, newest []byte
	for offset := range uint64(reports) {
		observed := bundle.IssuedAt + offset
		var databaseNow time.Time
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
			t.Fatal(err)
		}
		// The report protocol uses whole seconds, from issue through receipt.
		when := time.Unix(int64(observed), 0).UTC() // #nosec G115 -- a recent issue time plus a few seconds.
		if wait := when.Sub(databaseNow); wait > 0 {
			if wait > time.Duration(reports)*time.Second {
				t.Fatal("fixture observation is not near database time")
			}
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				t.Fatal(ctx.Err())
			}
		}
		raw, err := protocol.EncodeTapTrustApplicationReportV2(protocol.TapTrustApplicationReportV2{
			SchemaID: protocol.TapTrustApplicationReportV2SchemaID, ProtocolVersion: protocol.TapTrustApplicationReportV2ProtocolVersion,
			InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, PolicyIdentity: standing.Identity(),
			ObservedAt: observed, State: protocol.TapTrustApplicationReportV2StateVerified, AppliedTaps: standing.RepairRows(),
		})
		if err != nil {
			t.Fatal(err)
		}
		c.report(t, token, raw, http.StatusOK, "committed")
		if offset == 0 {
			oldest = raw
		}
		newest = raw
	}
	maintenance := retention.NewService(pool, audit.NewRetentionMaintenanceAppender())
	if _, err := maintenance.Run(ctx, retention.RunInput{
		RunID: uuid.NewString(), Class: retention.TransientAuthDeviceState, Policy: recoveryRetentionPolicy{},
	}); err != nil {
		t.Fatalf("run maintenance: %v", err)
	}
	var currentRows, previousRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE effective_revision=$2), count(*) FILTER (WHERE effective_revision=$3)
		FROM tap_reader_reports WHERE device_id=$1`, m.device, bundle.EffectiveRevision, previous.EffectiveRevision).Scan(&currentRows, &previousRows); err != nil {
		t.Fatal(err)
	}
	if currentRows != 1 || previousRows != 1 {
		t.Errorf("tap report counts after maintenance = %d current, %d previous; want 1 each", currentRows, previousRows)
	}

	const origin = "https://control.example.test"
	if err := httpapi.MountEffectivePolicyExplainerRoutes(m.router, httpapi.EffectivePolicyExplainerRoutesConfig{
		Sessions: readerBrowser{m.f.session}, Explainer: c.policies, ExpectedOrigin: origin, ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/devices/"+m.device.String()+"/effective-policy", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	response := httptest.NewRecorder()
	m.router.ServeHTTP(response, request)
	var explanation policy.EffectivePolicyExplanation
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &explanation) != nil {
		t.Fatalf("device effective policy = %d %s", response.Code, response.Body.String())
	}
	report := explanation.TapTrust.Report
	want := time.Unix(int64(bundle.IssuedAt+reports-1), 0) // #nosec G115 -- a recent issue time plus a few seconds.
	if report == nil || !report.ObservedAt.Equal(want) || report.AppliedTaps == nil || len(*report.AppliedTaps) != 1 || (*report.AppliedTaps)[0] != trustedTap {
		t.Fatalf("device tap trust report = %+v, want observation at %s with %s", report, want, trustedTap)
	}
	c.report(t, token, newest, http.StatusOK, "replayed")
	c.report(t, token, previousRaw, http.StatusOK, "replayed")
	c.report(t, token, oldest, http.StatusConflict, "")
}
