package httpapi

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMDMSettingsCommandsBrowserEnvelope(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		want   int
	}{
		{"query", func(r *http.Request) { r.URL.RawQuery = "x=1" }, 400},
		{"force-query", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"noncanonical-uuid", func(r *http.Request) {
			r.URL.Path = "/api/v1/mdm/enrolments/33333333333343338333333333333333/settings-commands"
		}, 400},
		{"duplicate-content-type", func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, 400},
		{"encoding", func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") }, 400},
		{"origin", func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") }, 400},
		{"fetch-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 400},
		{"duplicate-key", func(r *http.Request) { r.Header.Add("Idempotency-Key", "second-key-00001") }, 400},
		{"short-key", func(r *http.Request) {
			// #nosec G115 -- the strict limits reader proves 0 < n < MaxInt.
			r.Header.Set("Idempotency-Key", string(bytes.Repeat([]byte{'a'}, int(limits.IdempotencyKeyMinimumASCIIBytes)-1)))
		}, 400},
		{"long-key", func(r *http.Request) {
			// #nosec G115 -- the strict limits reader proves n < MaxInt, including room for n+1.
			r.Header.Set("Idempotency-Key", string(bytes.Repeat([]byte{'a'}, int(limits.IdempotencyKeyMaximumASCIIBytes)+1)))
		}, 400},
		{"csrf", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
		{"bearer-with-browser-framing", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.Header.Set("Authorization", "Bearer fixture-not-a-session")
		}, 400},
		{"bearer-without-agent-authority", func(r *http.Request) {
			for _, header := range []string{"Cookie", "X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
				r.Header.Del(header)
			}
			r.Header.Set("Authorization", "Bearer fixture-not-a-session")
		}, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := settingsCommandRequest(token, csrf, settingsTestBody, "envelope-"+uuid.NewString())
			tc.change(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.want {
				t.Fatalf("got=%d want=%d %s", response.Code, tc.want, response.Body.String())
			}
			assertSettingsEffects(t, h, 0)
		})
	}
}

// Validate the public schema emitted by this producer, not optional shared
// router registration (that is supplied separately as a root-owned hunk).
func TestMDMSettingsCommandsOpenAPIRequiresExplicitBoolean(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	document := map[string]any{"paths": map[string]any{}}
	addMDMSettingsCommandsOpenAPI(document)
	post := document["paths"].(map[string]any)["/api/v1/mdm/enrolments/{enrolmentId}/settings-commands"].(map[string]any)["post"].(map[string]any)
	schema := post["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	variants := schema["oneOf"].([]any)
	wantRequired := [][]string{{"command", "item", "enabled"}, {"command", "item", "deviceName"}, {"command", "item", "timeZone"}, {"command", "item", "image", "screen"}, {"command", "esimServerUrl"}, {"command", "confirmation"},
		{"command", "item", "sharedDevice"}, {"command"}, {"command", "userName", "forceDeletion"}, {"command", "deleteAllUsers", "forceDeletion"},
		{"command", "item", "deviceName", "expectedDeviceId"}}
	if len(schema) != 1 || len(variants) != len(wantRequired) {
		t.Fatalf("OpenAPI admits a different request union: %v", schema)
	}
	for index, raw := range variants {
		variant := raw.(map[string]any)
		properties := variant["properties"].(map[string]any)
		if variant["additionalProperties"] != false || !reflect.DeepEqual(variant["required"], wantRequired[index]) || len(properties) != len(wantRequired[index]) {
			t.Fatalf("OpenAPI variant %d is not closed: %v", index, variant)
		}
	}
	bound := variants[10].(map[string]any)["properties"].(map[string]any)
	if bound["expectedDeviceId"].(map[string]any)["format"] != "uuid" || bound["item"].(map[string]any)["const"] != "DeviceName" || bound["command"].(map[string]any)["const"] != "Settings" {
		t.Fatalf("endpoint precondition must be confined to Settings rename: %v", bound)
	}
	booleans := variants[0].(map[string]any)["properties"].(map[string]any)
	if booleans["enabled"].(map[string]any)["type"] != "boolean" || !reflect.DeepEqual(booleans["item"].(map[string]any)["enum"], []string{"DataRoaming", "PersonalHotspot", "Bluetooth", "AppAnalytics", "DiagnosticSubmission"}) {
		t.Fatalf("OpenAPI boolean variant drifted: %v", booleans)
	}
	url := variants[4].(map[string]any)["properties"].(map[string]any)["esimServerUrl"].(map[string]any)
	if url["pattern"] != "^https://" || url["maxLength"] != limits.ESIMServerURLASCIIBytes {
		t.Fatalf("OpenAPI carrier URL diverges from the HTTPS rule or sole limit: %v", url)
	}
	// Each Shared iPad bound comes from the limits file.
	shared := variants[6].(map[string]any)["properties"].(map[string]any)["sharedDevice"].(map[string]any)
	sharedFields := shared["properties"].(map[string]any)
	if shared["additionalProperties"] != false || shared["minProperties"] != 1 || len(sharedFields) != 11 ||
		sharedFields["autoLockTimeSeconds"].(map[string]any)["minimum"] != limits.SharedDeviceAutoLockMinimumSeconds ||
		sharedFields["userSessionTimeoutSeconds"].(map[string]any)["minimum"] != uint64(0) ||
		sharedFields["userSessionTimeoutSeconds"].(map[string]any)["x-minimumNonZero"] != limits.SharedDeviceSessionTimeoutMinimumSeconds ||
		sharedFields["passcodeLockGracePeriodSeconds"].(map[string]any)["maximum"] != limits.SharedDevicePasscodeGracePeriodMaximumSeconds ||
		sharedFields["residentUsers"].(map[string]any)["maximum"] != limits.SharedDeviceIntegerMaximum {
		t.Fatalf("OpenAPI Shared iPad object drifted: %v", shared)
	}
	guest := sharedFields["authenticatedTemporarySession"].(map[string]any)
	guestFields := guest["properties"].(map[string]any)
	if guest["type"] != "object" || guest["additionalProperties"] != false ||
		!reflect.DeepEqual(guest["required"], []string{"enabled"}) || len(guestFields) != 2 ||
		guestFields["enabled"].(map[string]any)["type"] != "boolean" ||
		guestFields["useManagedAccountPasswordAsDevicePasscode"].(map[string]any)["type"] != "boolean" {
		t.Fatalf("OpenAPI Authenticated Guest Mode object drifted: %v", guest)
	}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	if !reflect.DeepEqual(post["security"], security) {
		t.Fatalf("OpenAPI omits browser cookie security: %v", post["security"])
	}
	headers := map[string]map[string]any{}
	for _, raw := range post["parameters"].([]any) {
		parameter := raw.(map[string]any)
		if parameter["in"] == "header" {
			headers[parameter["name"].(string)] = parameter
		}
	}
	for _, name := range []string{"X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Content-Type"} {
		if parameter, ok := headers[name]; !ok || parameter["required"] != true {
			t.Fatalf("OpenAPI omits required browser header %s", name)
		}
	}
	for name, value := range map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Content-Type": "application/json"} {
		if headers[name]["schema"].(map[string]any)["const"] != value {
			t.Fatalf("OpenAPI browser header %s does not require %q", name, value)
		}
	}
	key := post["parameters"].([]any)[1].(map[string]any)["schema"].(map[string]any)
	if key["minLength"] != limits.IdempotencyKeyMinimumASCIIBytes || key["maxLength"] != limits.IdempotencyKeyMaximumASCIIBytes {
		t.Fatalf("OpenAPI diverges from sole limits: %v", key)
	}
}

func TestMDMSettingsCommandsActorIsolationAndEligibleIPad(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	key := "settings-isolated-key-0001"
	first := settingsSend(router, token, csrf, settingsTestBody, key)
	if first.Code != 202 {
		t.Fatalf("first=%d %s", first.Code, first.Body.String())
	}
	// Change only the authenticated actor. The same opaque key cannot retrieve
	// another Owner's receipt and instead queues a new actor-scoped intent.
	actor, session := uuid.New(), uuid.New()
	token2, csrf2 := bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32)
	td, cd := profileRemovalHTTPDigest("brewmdm.session-token/v1", token2), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf2)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{actor}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, []any{session, actor, td[:], cd[:]}},
	} {
		if _, err := h.ApplicationPool().Exec(t.Context(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(t.Context(), t, h.ApplicationPool(), session)
	second := settingsSend(router, token2, csrf2, settingsTestBody, key)
	if second.Code != 202 || second.Body.String() == first.Body.String() {
		t.Fatalf("actor isolation=%d %s", second.Code, second.Body.String())
	}
	assertSettingsEffects(t, h, 2)
	// Shared iPad is a persisted device fact, not a client claim. These selected
	// keys allow its device channel even without supervision or ADE.
	if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE mdm_devices SET model_family='iPad',shared_ipad=true; UPDATE mdm_enrolments SET supervised=false`); err != nil {
		t.Fatal(err)
	}
	response := settingsSend(router, token, csrf, `{"command":"Settings","item":"PersonalHotspot","enabled":true}`, "settings-ipad-key-0001")
	if response.Code != 202 {
		t.Fatalf("Shared iPad=%d %s", response.Code, response.Body.String())
	}
	assertSettingsEffects(t, h, 3)
}

type settingsBodyReadProbe struct {
	io.ReadCloser
	calls, bytes int
}

func (b *settingsBodyReadProbe) Read(p []byte) (int, error) {
	b.calls++
	n, err := b.ReadCloser.Read(p)
	b.bytes += n
	return n, err
}

func TestMDMSettingsCommandsAuthorisesBeforeReadingBody(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// Supply a complete Wallpaper JSON envelope at the maximum base64 size.
	// The image contents need not be valid: no decoder may see them.
	// #nosec G115 -- the strict limits reader bounds the byte count to 16 MiB.
	encodedSize := base64.StdEncoding.EncodedLen(int(limits.WallpaperImageBytes))
	body := `{"command":"Settings","item":"Wallpaper","screen":"both","image":"` + strings.Repeat("A", encodedSize) + `"}`
	for _, tc := range []struct {
		name  string
		token []byte
	}{
		{"no-cookie", nil},
		{"unknown-session", bytes.Repeat([]byte{0x33}, len(token))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := settingsCommandRequest(tc.token, csrf, body, "auth-first-"+uuid.NewString())
			if tc.token == nil {
				request.Header.Del("Cookie")
			}
			counter := &settingsBodyReadProbe{ReadCloser: request.Body}
			request.Body = counter
			defer func() { _ = request.Body.Close() }()
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized || counter.calls != 0 {
				t.Fatalf("status=%d reads=%d bytes=%d of %d: want 401 without a body read", response.Code, counter.calls, counter.bytes, request.ContentLength)
			}
		})
	}
	assertSettingsEffects(t, h, 0)
}
