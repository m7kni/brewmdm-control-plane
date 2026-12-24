package credentialalarm_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

// The production composition: a client over the file custody resolver. Only
// the key's configured expiry leaves custody; the alarm follows the shared
// schedule once per (expiry, window), escalates on the stored expiry while
// the file is unreadable, reaches the expired window for an expired key and
// clears when the key is replaced.
func TestReportAppleBusinessCredentialExpiryFollowsCustodyExpiry(t *testing.T) {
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
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	path := filepath.Join(t.TempDir(), "apple-business.json")
	const marker = "SYNTHETIC-PRIVATE-KEY-MARKER"
	writeKey := func(version string, expires time.Time, mode os.FileMode) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"version": version, "clientId": "BUSINESSAPI.synthetic", "keyId": "synthetic-key", "privateKeyPem": "-----BEGIN PRIVATE KEY-----\n" + marker + "\n-----END PRIVATE KEY-----\n", "expiresAt": expires.UTC().Format(time.RFC3339Nano)})
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	client := func(version string) *applebusiness.Client {
		t.Helper()
		resolver, err := applebusiness.NewFileResolver("https://control.example.test", applebusiness.CredentialPath(path), version)
		if err != nil {
			t.Fatal(err)
		}
		c, err := applebusiness.NewClient("https://control.example.test", applebusiness.CredentialPath(path), resolver)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	source := client("v1")
	tick := func(want bool) {
		t.Helper()
		recorded, err := credentialalarm.ReportAppleBusinessCredentialExpiry(ctx, pool, source, service)
		if err != nil || recorded != want {
			t.Fatalf("report = (%v, %v), want (%v, nil)", recorded, err, want)
		}
	}
	failing := func(want bool) {
		t.Helper()
		recorded, err := credentialalarm.ReportAppleBusinessCredentialExpiry(ctx, pool, source, service)
		if recorded != want || !errors.Is(err, applebusiness.ErrCredentialUnavailable) {
			t.Fatalf("unreadable custody = (%v, %v), want (%v, ErrCredentialUnavailable)", recorded, err, want)
		}
		if strings.Contains(err.Error(), path) || strings.Contains(err.Error(), marker) {
			t.Fatal("the returned error carries custody detail")
		}
		if cause := credentialalarm.ClassifyAppleBusinessFailure(err); cause != credentialalarm.FailureCauseCustodyUnavailable {
			t.Fatalf("cause %q", cause)
		}
	}
	window := func() credentialalarm.Window {
		t.Helper()
		read, err := reads.Active(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		for _, alarm := range read.Alarms {
			if alarm.Kind == credentialalarm.KindAppleBusinessAPI {
				return alarm.Window
			}
		}
		return ""
	}

	// No file yet and nothing stored: nothing is observed or claimed.
	failing(false)
	if got := count(ctx, t, pool, `SELECT (SELECT count(*) FROM apple_business_credential_observations)+(SELECT count(*) FROM mdm_credential_expiry_alarms)`); got != 0 {
		t.Fatalf("an unreadable first observation stored %d rows", got)
	}
	writeKey("v1", now.Add(170*day), 0o600) // Apple's keys last up to 180 days
	tick(false)
	writeKey("v1", now.Add(50*day), 0o600)
	tick(true)
	tick(false)
	if got := window(); got != credentialalarm.Window60 {
		t.Fatalf("window %q, want 60d", got)
	}
	writeKey("v1", now.Add(6*day), 0o600)
	tick(true)
	if got := window(); got != credentialalarm.Window7 {
		t.Fatalf("window %q, want 7d", got)
	}
	disconnected, err := reads.WithoutAppleBusiness().Active(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	for _, alarm := range disconnected.Alarms {
		if alarm.Kind == credentialalarm.KindAppleBusinessAPI {
			t.Fatal("the disconnected process surfaced a stored Apple Business alarm")
		}
	}
	if got := window(); got != credentialalarm.Window7 {
		t.Fatalf("disconnecting hid the durable claim from a connected process: %q", got)
	}

	// The file becomes group-readable: custody refuses it, but the stored
	// expiry still escalates once it lapses.
	writeKey("v1", now.Add(6*day), 0o644)
	failing(false)
	if _, err := pool.Exec(ctx, `UPDATE apple_business_credential_observations SET expires_at=$1`, now.Add(-time.Hour).UTC().Truncate(time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	failing(true)
	failing(false)
	if got := window(); got != credentialalarm.WindowExpired {
		t.Fatalf("window %q, want expired on the stored expiry", got)
	}

	// An expired key in custody still reports its expiry.
	writeKey("v1", now.Add(-2*time.Hour), 0o600)
	tick(true)
	if got := window(); got != credentialalarm.WindowExpired {
		t.Fatalf("window %q, want expired", got)
	}

	// The key is replaced: a new version and a new expiry. The configured
	// version must follow, and the earlier claims stop showing.
	writeKey("v2", now.Add(180*day), 0o600)
	failing(false)
	source = client("v2")
	tick(false)
	if got := window(); got != "" {
		t.Fatalf("a replaced key still shows window %q", got)
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM notification_deliveries d JOIN mdm_credential_expiry_alarms a ON a.id=d.event_record_id WHERE a.credential_kind='apple-business-api'`); got != 4 {
		t.Fatalf("deliveries %d, want 4 (60d, 7d, expired on stored, expired)", got)
	}
	var stored string
	if err := pool.QueryRow(ctx, `SELECT concat_ws(' ',(SELECT string_agg(row_to_json(o)::text,' ') FROM apple_business_credential_observations o),(SELECT string_agg(row_to_json(a)::text,' ') FROM mdm_credential_expiry_alarms a),(SELECT string_agg(row_to_json(d)::text,' ') FROM notification_deliveries d))`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{marker, "BUSINESSAPI.synthetic", "synthetic-key", path, "v2"} {
		if strings.Contains(stored, secret) {
			t.Fatal("custody content reached the alarm rows or notifications")
		}
	}
}
