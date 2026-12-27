package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMountedProfileReturnChoices(t *testing.T) {
	for _, scenario := range []struct {
		name string
		ade  bool
		aged bool
	}{
		{name: "profile-only"},
		{name: "both-modes", ade: true},
		{name: "profile-only-aged-proof", aged: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			op, id, _ := enrolledReturnPredecessor(t, scenario.ade)
			f, ctx := op.f, t.Context()
			owner, wifi, mixed, raw, _ := op.requestFixture(ctx, t, id)
			sessions := auth.NewStore(f.pool)
			commands, materialiser, err := newMDMDestructiveRuntime(f.process, f.pool, sessions, f.factory)
			if err != nil {
				t.Fatal(err)
			}
			lifecycle, err := newMDMEnrolmentLifecycleRuntime(f.process, f.pool, f.manager, sessions, f.routes, f.prep.core)
			if err != nil {
				t.Fatal(err)
			}
			if err := bindProfileReturn(commands, materialiser, lifecycle, f.manager); err != nil {
				t.Fatal(err)
			}
			limits, err := adminapi.LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			reads, _, err := newMDMDeviceRuntime(f.process, f.pool, sessions, limits)
			if err != nil {
				t.Fatal(err)
			}
			router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: databaseReadiness{pool: f.pool}, OIDCSessionAuthority: true, MDMDevices: reads, MDMDestructive: commands})
			if err != nil {
				t.Fatal(err)
			}
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := f.h.MigrationPool().Exec(ctx, sql, args...); err != nil {
					t.Fatal(err)
				}
			}
			if scenario.aged {
				// Choice readback precedes step-up in the browser.
				exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, owner.ID)
			}
			type action struct {
				Action  string              `json:"action"`
				On      bool                `json:"available"`
				Reason  string              `json:"reason"`
				ADE     []map[string]string `json:"wifiProfiles"`
				Profile []map[string]string `json:"profileWifiProfiles"`
			}
			read := func(prefer bool) action {
				t.Helper()
				token, csrf := sha256.Sum256([]byte("fixture-token-"+owner.ID)), sha256.Sum256([]byte("fixture-csrf-"+owner.ID))
				csrfValue := base64.RawURLEncoding.EncodeToString(csrf[:])
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, f.process.PublicOrigin+"/api/v1/mdm/enrolments/"+id.String(), nil)
				r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(token[:]), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfValue, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				r.Header.Set("X-CSRF-Token", csrfValue)
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				r.Header.Set("Sec-Fetch-Mode", "cors")
				if prefer {
					r.Header.Set("Prefer", "return-to-service-choices")
				}
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("detail status %d, cache %q", w.Code, w.Header().Get("Cache-Control"))
				}
				for _, forbidden := range []string{mixed.String(), canary, base64.StdEncoding.EncodeToString(raw)} {
					if bytes.Contains(w.Body.Bytes(), []byte(forbidden)) {
						t.Fatal("detail disclosed unqualified profile or raw material")
					}
				}
				var detail struct{ Actions []action }
				if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
					t.Fatal(err)
				}
				for _, a := range detail.Actions {
					if a.Action == "return-to-service" {
						return a
					}
				}
				t.Fatal("detail is missing the Return to Service action")
				return action{}
			}
			if a := read(false); a.On || a.ADE != nil || a.Profile != nil {
				t.Fatal("ordinary detail leaked Return to Service choices")
			}
			choicesMatch := func(choices []map[string]string) bool {
				return len(choices) == 1 && len(choices[0]) == 2 && choices[0]["id"] == wifi.String() && choices[0]["name"] == "Wi-Fi profile"
			}
			a := read(true)
			if !a.On || a.Reason != "" || !choicesMatch(a.Profile) {
				t.Fatal("qualified predecessor did not offer the approved profile Return to Service choice")
			}
			if scenario.ade && !choicesMatch(a.ADE) || !scenario.ade && a.ADE != nil {
				t.Fatal("ADE choices did not follow independent qualification")
			}
			exec(`UPDATE access_assignments SET role='admin',current_role_event_id=NULL WHERE user_id=$1`, owner.UserID)
			a = read(true)
			if !a.On || a.Reason != "" || !choicesMatch(a.Profile) || (scenario.ade && !choicesMatch(a.ADE)) {
				t.Fatal("Admin did not receive profile Return to Service parity")
			}
			testdb.AssignCustomRole(t, f.h, owner.UserID, owner.UserID, "fleet.read", "device.destructive")
			a = read(true)
			if a.Profile != nil || a.On != scenario.ade || scenario.ade && !choicesMatch(a.ADE) || !scenario.ade && !strings.Contains(a.Reason, "profile issuance permission") {
				t.Fatal("destructive authority alone offered profile choices or lost the eligible ADE choice")
			}
			exec(`UPDATE access_assignments SET role='auditor',custom_role_id=NULL,current_role_event_id=NULL WHERE user_id=$1`, owner.UserID)
			refused := func(reason string) {
				t.Helper()
				if a := read(true); a.On || a.ADE != nil || a.Profile != nil || !strings.Contains(a.Reason, reason) {
					t.Fatalf("expected disabled Return to Service with reason containing %q, got %q", reason, a.Reason)
				}
			}
			refused("erase permission")
			exec(`UPDATE access_assignments SET role='owner',current_role_event_id=NULL WHERE user_id=$1`, owner.UserID)
			if scenario.ade {
				exec(`UPDATE mdm_ade_profiles SET retired_at=clock_timestamp(),retired_by=$1 WHERE server_id='server' AND profile_uuid='profile'`, owner.UserID)
				if a := read(true); !a.On || a.ADE != nil || !choicesMatch(a.Profile) {
					t.Fatal("profile eligibility depended on the ADE assignment")
				}
			}
			exec(`UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, id)
			refused("requires confirmed supervision")
			exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, id)
			exec(`UPDATE mdm_profiles SET archived_at=clock_timestamp() WHERE id=$1`, wifi)
			refused("stored Wi-Fi profile")
			exec(`UPDATE mdm_device_os_observations SET observed_at=clock_timestamp()-interval '7 days' WHERE device_channel_id=$1`, operatorReturnDevice)
			refused("current OS version observation")
			var untouched bool
			if err := f.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM mdm_commands WHERE request_type='EraseDevice')
 AND NOT EXISTS (SELECT 1 FROM mdm_rts_successor_handoffs)
 AND NOT EXISTS (SELECT 1 FROM mdm_profile_issuance_receipts)
 AND NOT EXISTS (SELECT 1 FROM mdm_rts_successor_bootstrap_escrow)`).Scan(&untouched); err != nil || !untouched {
				t.Fatalf("advisory read left destructive effects: %t, %v", untouched, err)
			}
		})
	}
}
