package adesync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// These expectations come from the Apple lab bodies (identifiers made synthetic), not the decoder.
func recordedBody(t *testing.T, name, digest, endpoint string) string {
	t.Helper()
	var raw, redaction []byte
	var err, redactionErr error
	// Keep filesystem access closed to the two approved fixture pairs.
	switch name {
	case "fetch":
		raw, err = os.ReadFile("testdata/recorded/fetch/response.json")
		redaction, redactionErr = os.ReadFile("testdata/recorded/fetch/redaction.json")
	case "sync":
		raw, err = os.ReadFile("testdata/recorded/sync/response.json")
		redaction, redactionErr = os.ReadFile("testdata/recorded/sync/redaction.json")
	default:
		t.Fatalf("unknown recorded fixture %q", name)
	}
	if err != nil {
		t.Fatalf("required recorded fixture: %v", err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		t.Fatal("recorded response hash differs from approved capture")
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	var inspect func(any)
	inspect = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for key, val := range x {
				switch strings.ToLower(key) {
				case "cursor":
					if val != "PLACEHOLDER_CURSOR" {
						t.Fatal("unmasked cursor")
					}
				case "access_token", "access_secret", "consumer_key", "consumer_secret", "auth_session", "auth_session_token", "authorization", "headers", "request_headers", "response_headers":
					t.Fatalf("unexpected sensitive field %q", key)
				}
				inspect(val)
			}
		case []any:
			for _, val := range x {
				inspect(val)
			}
		case string:
			if strings.Contains(strings.ToLower(x), "bearer ") {
				t.Fatal("unexpected bearer material")
			}
		}
	}
	inspect(body)
	if redactionErr != nil {
		t.Fatal(redactionErr)
	}
	var got any
	if err := json.Unmarshal(redaction, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"endpoint": endpoint, "status": float64(200), "replacements": []any{map[string]any{"path": "/cursor", "key": "cursor", "placeholder": "PLACEHOLDER_CURSOR"}}, "omitted_headers": []any{"all request headers (names and values)", "all response headers (names and values)"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("redaction declaration differs from approved capture")
	}
	return string(raw)
}

func TestRecordedApplePagesPostgres(t *testing.T) {
	t.Parallel()
	fetch := recordedBody(t, "fetch", "fe0959a5147b02221dffcaf882ee23455da6ffadcd3d43832bf82312041c0b36", "/server/devices")
	syncPage := recordedBody(t, "sync", "859b84b7520136bfe16f5fd228aa740809564dddd18f4fb33921173013a1e014", "/devices/sync")
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	calls := 0
	client := wireClient(t, func(r *http.Request) (*http.Response, error) {
		calls++
		wantPath, body := "/devices/sync", syncPage
		if calls == 1 {
			wantPath, body = "/server/devices", fetch
		}
		if calls > 3 || r.URL.Path != wantPath || r.Method != http.MethodPost {
			t.Fatalf("unexpected recorded request: %s %s", r.Method, r.URL.Path)
		}
		request, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		var input map[string]any
		if err := json.Unmarshal(request, &input); err != nil {
			t.Fatal(err)
		}
		if calls == 1 {
			if cursor, ok := input["cursor"]; ok && cursor != "" {
				t.Fatal("initial fetch resumed a cursor")
			}
		} else if input["cursor"] != "PLACEHOLDER_CURSOR" {
			t.Fatal("incremental request did not use persisted checkpoint")
		}
		return reply(200, body), nil
	})
	service, err := New(client, store, Binding{"recorded-server", "recorded-v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return fixtureNow }
	// Inspect actual SQL projection, including chronology and operation identities.
	projection := func(status, profile string, effective int64, operations int) string {
		t.Helper()
		rows, err := h.ApplicationPool().Query(ctx, `SELECT serial_number,document->>'profile_status',COALESCE(document->>'profile_uuid',''),effective_second,effective_nanosecond,deleted FROM mdm_ade_devices WHERE server_id='recorded-server' ORDER BY serial_number`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		serials := []string{}
		for rows.Next() {
			var serial, actualStatus, actualProfile string
			var second int64
			var nano int
			var deleted bool
			if err := rows.Scan(&serial, &actualStatus, &actualProfile, &second, &nano, &deleted); err != nil {
				t.Fatal(err)
			}
			if actualStatus != status || actualProfile != profile || second != effective || nano != 0 || deleted {
				t.Fatalf("recorded projection mismatch for %s", serial)
			}
			serials = append(serials, serial)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(serials, []string{"C02SYNTH0001", "DNPSYNTH0002"}) {
			t.Fatalf("recorded serials mismatch: %v", serials)
		}
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_device_operations WHERE server_id='recorded-server'`).Scan(&count); err != nil || count != operations {
			t.Fatalf("operation count=%d err=%v", count, err)
		}
		if operations != 0 {
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_device_operations WHERE server_id='recorded-server' AND serial_number IN ('C02SYNTH0001','DNPSYNTH0002') AND op_type='modified' AND op_date='2026-10-09T20:44:57Z' AND document->>'profile_status'='assigned' AND document->>'profile_uuid'='A0000000000000000000000000000001'`).Scan(&count); err != nil || count != 2 {
				t.Fatalf("recorded operation identity mismatch count=%d err=%v", count, err)
			}
		}
		var snapshot string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(d) ORDER BY serial_number)::text FROM mdm_ade_devices d WHERE server_id='recorded-server'`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		var cursor string
		var observed time.Time
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value,cursor_observed_at FROM mdm_ade_sync_state WHERE server_id='recorded-server' AND credential_version='recorded-v1'`).Scan(&cursor, &observed); err != nil || cursor != "PLACEHOLDER_CURSOR" || !observed.Equal(fixtureNow) {
			t.Fatal("recorded checkpoint mismatch")
		}
		return snapshot
	}
	if err := service.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	initial, _ := time.Parse(time.RFC3339, "2026-10-09T20:37:48Z")
	projection("empty", "", initial.Unix(), 0)
	if err := service.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	assigned, _ := time.Parse(time.RFC3339, "2026-10-09T20:44:57Z")
	before := projection("assigned", "A0000000000000000000000000000001", assigned.Unix(), 2)
	if err := service.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	after := projection("assigned", "A0000000000000000000000000000001", assigned.Unix(), 2)
	if before != after || calls != 3 {
		t.Fatal("replayed recorded sync changed effective facts or wire sequence")
	}
}
