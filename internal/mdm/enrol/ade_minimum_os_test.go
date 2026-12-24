package enrol

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
)

type adeMinimumSlot struct {
	minimum                    string
	observed, target, snapshot *string
}

func adeMinimumSlots(ctx context.Context, t *testing.T, pool *pgxpool.Pool) map[string]adeMinimumSlot {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT reason,minimum_os,observed_os,target_os,catalogue_snapshot_id::text FROM mdm_ade_minimum_refusal_slots`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	slots := map[string]adeMinimumSlot{}
	for rows.Next() {
		var reason string
		var s adeMinimumSlot
		if err := rows.Scan(&reason, &s.minimum, &s.observed, &s.target, &s.snapshot); err != nil {
			t.Fatal(err)
		}
		slots[reason] = s
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return slots
}

func text(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

// seedADEMinimumCatalogue records a current catalogue whose dates follow the
// database clock, so the availability window never depends on a fixed day.
func seedADEMinimumCatalogue(ctx context.Context, t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	var today time.Time
	if err := pool.QueryRow(ctx, `SELECT (clock_timestamp() AT TIME ZONE 'UTC')::date::timestamp`).Scan(&today); err != nil {
		t.Fatal(err)
	}
	day := func(offset int) string { return today.AddDate(0, 0, offset).Format("2006-01-02") }
	record := func(version, build string, posted, expires int, devices ...string) map[string]any {
		return map[string]any{"ProductVersion": version, "Build": build, "PostingDate": day(posted), "ExpirationDate": day(expires), "SupportedDevices": devices}
	}
	document := map[string]any{
		"PublicAssetSets": map[string]any{"macOS": []any{
			record("27.0.1", "26A434", -10, 90, "J274AP", "VMA2MACOSAP"),
			record("27.1", "26B100", -1, 90, "J274AP"),
			// Not yet posted, and already expired: neither is offered today.
			record("27.2", "26C100", 1, 90, "J274AP", "VMA2MACOSAP"),
			record("27.0.5", "26A500", -30, 0, "VMA2MACOSAP"),
			record("26.7.1", "25G241", -10, 90, "J132AP", "J274AP"),
		}},
		"PublicBackgroundSecurityImprovements": map[string]any{"macOS": []any{
			func() map[string]any {
				r := record("27.9", "26Z1a", -10, 90, "J274AP", "VMA2MACOSAP")
				r["ProductVersionExtra"], r["PrerequisiteBuild"] = "(a)", "26A434"
				return r
			}(),
		}},
	}
	body, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	digest := sha256.Sum256(body)
	if _, err := pool.Exec(ctx, `WITH s AS (INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,fetched_at,response_status,content_type,body,body_sha256,parser_version)
 VALUES($1,'https://gdmf.apple.com/v2/pmv',date_trunc('milliseconds',clock_timestamp()),200,'application/json',$2,$3,1) RETURNING id,fetched_at)
 UPDATE mdm_software_update_catalogue_state SET last_attempt_at=s.fetched_at,next_attempt_at=s.fetched_at+interval '24 hours',last_success_at=s.fetched_at,last_error_code=NULL,current_snapshot_id=s.id FROM s WHERE singleton`, id, body, digest[:]); err != nil {
		t.Fatal(err)
	}
	return id
}

func macObservation(os string, canRequest *bool, deviceID *string) adeMinimumObservation {
	o := adeMinimumObservation{serial: adeMinimumMacSerial, product: "Mac14,2", osVersion: os}
	if canRequest != nil {
		o.canRequest = machineinfo.OptionalBool{Present: true, Value: *canRequest}
	}
	if deviceID != nil {
		o.deviceID = machineinfo.OptionalString{Present: true, Value: *deviceID}
	}
	return o
}

func ptr[T any](v T) *T { return &v }

func serveADEMinimum(t *testing.T, g *ADEMinimumOS, o adeMinimumObservation) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mdm/v1/ade/enroll", nil)
	w := httptest.NewRecorder()
	admitted, _ := g.admit(w, r, o)
	return w, admitted
}

func TestADEMinimumOSHandlerFloor(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	ctx, pool := f.ctx, f.pool
	g, err := NewADEMinimumOS(pool, f.prep, f.verifier, "27.0")
	if err != nil {
		t.Fatal(err)
	}

	// No accepted catalogue yet: a below-floor device that could update is
	// refused as retryable server unavailability, and the attempt is recorded.
	w, admitted := serveADEMinimum(t, g, macObservation("26.4", ptr(true), ptr("J274AP")))
	if admitted || w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 {
		t.Fatalf("catalogue unavailable: admitted=%v status=%d body=%q", admitted, w.Code, w.Body.String())
	}
	if s, ok := adeMinimumSlots(ctx, t, pool)["catalogue-unavailable"]; !ok || s.minimum != "27.0" || text(s.observed) != "26.4" || s.target != nil || s.snapshot != nil {
		t.Fatalf("catalogue-unavailable slot=%+v present=%v", s, ok)
	}

	snapshot := seedADEMinimumCatalogue(ctx, t, pool)

	// Below floor with update capability: Apple's documented 403 naming the
	// lowest ordinary version at or above the floor that the catalogue offers
	// that device today (J274AP is also offered 27.1, which is not named).
	for device, want := range map[string]string{"J274AP": "27.0.1", "VMA2MACOSAP": "27.0.1"} {
		w, admitted = serveADEMinimum(t, g, macObservation("26.4", ptr(true), ptr(device)))
		if admitted || w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s: admitted=%v status=%d content-type=%q", device, admitted, w.Code, w.Header().Get("Content-Type"))
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		details, _ := body["details"].(map[string]any)
		if body["code"] != "com.apple.softwareupdate.required" || len(body) != 2 || details == nil || details["OSVersion"] != want || len(details) != 1 {
			t.Fatalf("%s: softwareupdate.required body=%s", device, w.Body.String())
		}
		s := adeMinimumSlots(ctx, t, pool)["software-update-required"]
		if s.minimum != "27.0" || text(s.observed) != "26.4" || text(s.target) != want || text(s.snapshot) != snapshot.String() {
			t.Fatalf("%s: software-update-required slot minimum=%s observed=%s target=%s snapshot=%s", device, s.minimum, text(s.observed), text(s.target), text(s.snapshot))
		}
	}

	// Below floor without update capability: a clear, final refusal (no body
	// to retry against), recorded for the console. Absent and false alike.
	for _, capability := range []*bool{nil, ptr(false)} {
		w, admitted = serveADEMinimum(t, g, macObservation("26.3", capability, ptr("J274AP")))
		if admitted || w.Code != http.StatusForbidden || w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" {
			t.Fatalf("no capability: admitted=%v status=%d body=%q", admitted, w.Code, w.Body.String())
		}
		if s, ok := adeMinimumSlots(ctx, t, pool)["update-not-supported"]; !ok || s.minimum != "27.0" || text(s.observed) != "26.3" || s.target != nil || s.snapshot != nil {
			t.Fatalf("update-not-supported slot=%+v present=%v", s, ok)
		}
	}

	// The other closed refusals, each recorded in its own slot.
	for reason, o := range map[string]adeMinimumObservation{
		"os-version-unavailable":       macObservation("", ptr(true), ptr("J274AP")),
		"update-device-id-unavailable": macObservation("26.2", ptr(true), nil),
		"no-eligible-release":          macObservation("26.1", ptr(true), ptr("J132AP")),
	} {
		w, admitted = serveADEMinimum(t, g, o)
		if admitted || w.Code != http.StatusForbidden || w.Body.Len() != 0 {
			t.Fatalf("%s: admitted=%v status=%d body=%q", reason, admitted, w.Code, w.Body.String())
		}
		s, ok := adeMinimumSlots(ctx, t, pool)[reason]
		if !ok || s.minimum != "27.0" || text(s.observed) != map[string]string{"os-version-unavailable": "<nil>", "update-device-id-unavailable": "26.2", "no-eligible-release": "26.1"}[reason] || s.target != nil {
			t.Fatalf("%s slot=%+v present=%v", reason, s, ok)
		}
		if (reason == "no-eligible-release") != (text(s.snapshot) == snapshot.String()) {
			t.Fatalf("%s snapshot=%s", reason, text(s.snapshot))
		}
	}

	// At or above the floor, and iOS/iPadOS at any version, pass unchanged:
	// nothing written to the response and nothing recorded.
	before := adeMinimumSlots(ctx, t, pool)
	for name, o := range map[string]adeMinimumObservation{
		"at floor":          macObservation("27.0", nil, nil),
		"at floor short":    macObservation("27", ptr(false), nil),
		"above floor":       macObservation("27.0.1", ptr(true), ptr("J274AP")),
		"next major":        macObservation("28.0", nil, nil),
		"iPhone below":      {serial: adeMinimumPhoneSerial, product: "iPhone15,2", osVersion: "18.0"},
		"iPad no OS":        {serial: adeMinimumPhoneSerial, product: "iPad13,1"},
		"virtual Mac at 27": {serial: adeMinimumMacSerial, product: "VirtualMac2,1", osVersion: "27.0"},
		// Unclassified hardware is left to the issuer's platform admission,
		// which refuses it exactly as before; the floor records nothing.
		"unclassified": {serial: adeMinimumMacSerial, product: "Unknown1,1", osVersion: "26.0"},
	} {
		w, admitted = serveADEMinimum(t, g, o)
		if !admitted || w.Code != http.StatusOK || w.Body.Len() != 0 || len(w.Header()) != 0 {
			t.Fatalf("%s: admitted=%v status=%d body=%q header=%v", name, admitted, w.Code, w.Body.String(), w.Header())
		}
	}
	after := adeMinimumSlots(ctx, t, pool)
	for reason, s := range before {
		if a := after[reason]; text(a.observed) != text(s.observed) || text(a.target) != text(s.target) {
			t.Fatalf("admission rewrote %s", reason)
		}
	}
	if len(after) != len(before) {
		t.Fatal("admission recorded a refusal")
	}

	// A replayed below-floor MachineInfo for a serial not assigned to this
	// instance's ADE server (or assigned only to an iOS profile) never reaches
	// a refusal slot: it continues to the issuer, which refuses it at
	// reservation exactly as before the floor existed.
	before = adeMinimumSlots(ctx, t, pool)
	for name, o := range map[string]adeMinimumObservation{
		"unassigned capable":   {serial: "ABSENTSERIAL", product: "Mac14,2", osVersion: "26.0", canRequest: machineinfo.OptionalBool{Present: true, Value: true}, deviceID: machineinfo.OptionalString{Present: true, Value: "J274AP"}},
		"unassigned incapable": {serial: "ABSENTSERIAL", product: "Mac14,2", osVersion: "26.0"},
		"unassigned no OS":     {serial: "ABSENTSERIAL", product: "Mac14,2"},
		"iOS-profile serial":   {serial: adeMinimumPhoneSerial, product: "Mac14,2", osVersion: "26.0"},
		"empty serial":         {product: "Mac14,2", osVersion: "26.0"},
	} {
		w, admitted = serveADEMinimum(t, g, o)
		if !admitted || w.Code != http.StatusOK || w.Body.Len() != 0 || len(w.Header()) != 0 {
			t.Fatalf("%s: floor answered an unassigned serial: admitted=%v status=%d", name, admitted, w.Code)
		}
	}
	after = adeMinimumSlots(ctx, t, pool)
	if len(after) != len(before) {
		t.Fatal("unassigned serial created a refusal slot")
	}
	for reason, s := range before {
		if a := after[reason]; text(a.observed) != text(s.observed) || text(a.target) != text(s.target) || text(a.snapshot) != text(s.snapshot) {
			t.Fatalf("unassigned serial overwrote the %s slot: %+v -> %+v", reason, s, a)
		}
	}

	// A failed assignment read is not "unassigned". Each read the check makes
	// fails in turn (the credential preparation, then the synced readback) for
	// the ASSIGNED below-floor Mac: it is refused as retryable server
	// unavailability with an empty body, and nothing is recorded.
	slotImage := func() string {
		t.Helper()
		var image string
		if err := f.migration.QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY reason),'[]')::text FROM mdm_ade_minimum_refusal_slots s`).Scan(&image); err != nil {
			t.Fatal(err)
		}
		return image
	}
	for _, table := range []string{"mdm_instance_credentials", "mdm_ade_devices"} {
		image := slotImage()
		if _, err := f.migration.Exec(ctx, `REVOKE SELECT ON `+table+` FROM brewmdm_app`); err != nil {
			t.Fatal(err)
		}
		w, admitted = serveADEMinimum(t, g, macObservation("26.4", ptr(true), ptr("J274AP")))
		if _, err := f.migration.Exec(ctx, `GRANT SELECT ON `+table+` TO brewmdm_app`); err != nil {
			t.Fatal(err)
		}
		if admitted || w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" {
			t.Fatalf("%s read failure: assigned below-floor Mac admitted=%v status=%d body=%q", table, admitted, w.Code, w.Body.String())
		}
		if slotImage() != image {
			t.Fatalf("%s read failure recorded a refusal", table)
		}
	}
	// With both reads restored the same Mac meets the floor's 403 again.
	w, admitted = serveADEMinimum(t, g, macObservation("26.4", ptr(true), ptr("J274AP")))
	if admitted || w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("restored reads: admitted=%v status=%d", admitted, w.Code)
	}

	// The hook rechecks the original claims with the SAME verifier: zero
	// claims yield no observation and therefore no admission.
	if _, err := g.observe(ctx, machineinfo.VerifiedClaims{}); err == nil {
		t.Fatal("zero claims observed")
	}
}
