package localadmin_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

const localAdminBrowserOrigin = "https://console.example.test"

// TestOIDCLocalAdminPasswordAuthority exercises the real HTTP boundary,
// including the transaction that records the actor. No device is contacted.
func TestOIDCLocalAdminPasswordAuthority(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: revealFixtureReadiness{}, OIDCSessionAuthority: true,
		MDMLocalAdmin: &httpapi.MDMLocalAdminRoutesConfig{Sessions: auth.NewStore(x.app), Service: x.service, ExpectedOrigin: localAdminBrowserOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Create the isolated targets before replacing the fixture Owner's cookies.
	roles := []string{"owner", "admin", "operator", "auditor"}
	type target struct{ enrolment, credential uuid.UUID }
	targets := make([]target, len(roles))
	for i := range targets {
		targets[i].enrolment, targets[i].credential = x.created(t, owner)
	}
	for i, role := range roles {
		t.Run(role, func(t *testing.T) {
			enrolment, credential := targets[i].enrolment, targets[i].credential
			actor := owner
			if role != "owner" {
				actor = x.session(t, role)
			}
			post := x.localAdminOIDCPost(t, router, actor)
			path := "/api/v1/mdm/enrolments/" + enrolment.String() + "/local-admin"
			revealBody := `{"credentialId":"` + credential.String() + `","reasonCode":"device_recovery"}`
			const rotationKey = "fixture-local-admin-rotation"
			canUsePasswords := role == "owner" || role == "admin"

			var fixturePassword string
			t.Run("reveal", func(t *testing.T) {
				x.localAdminProof(t, actor, false)
				assertLocalAdminRefusal(t, post(path+"/reveal", revealBody, ""), http.StatusForbidden, canUsePasswords)
				x.localAdminProof(t, actor, true)
				if !canUsePasswords {
					assertLocalAdminRefusal(t, post(path+"/reveal", revealBody, ""), http.StatusForbidden, false)
					return
				}
				other, _ := x.enrol(t, "", "macos")
				wrong := "/api/v1/mdm/enrolments/" + other.String() + "/local-admin/reveal"
				assertLocalAdminRefusal(t, post(wrong, revealBody, ""), http.StatusConflict, false)
				w := post(path+"/reveal", revealBody, "")
				var revealed localadmin.Reveal
				if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &revealed) != nil ||
					revealed.EnrolmentID != enrolment || revealed.CredentialID != credential || revealed.Password == "" || revealed.State != localadmin.StateCurrent || !revealed.GenerationCurrent {
					t.Fatalf("reveal = HTTP %d; want the exact non-cacheable synthetic custody version", w.Code)
				}
				fixturePassword = revealed.Password
			})

			var receipt localadmin.Receipt
			t.Run("rotation", func(t *testing.T) {
				x.reportAccounts(t, enrolment, "fleetadmin")
				x.localAdminProof(t, actor, false)
				assertLocalAdminRefusal(t, post(path+"/rotations", `{}`, rotationKey), http.StatusForbidden, canUsePasswords)
				x.localAdminProof(t, actor, true)
				if !canUsePasswords {
					assertLocalAdminRefusal(t, post(path+"/rotations", `{}`, rotationKey), http.StatusForbidden, false)
					return
				}
				other, _ := x.enrol(t, "", "macos")
				wrong := "/api/v1/mdm/enrolments/" + other.String() + "/local-admin/rotations"
				assertLocalAdminRefusal(t, post(wrong, `{}`, rotationKey), http.StatusBadRequest, false)
				w := post(path+"/rotations", `{}`, rotationKey)
				if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &receipt) != nil ||
					receipt.EnrolmentID != enrolment || receipt.CredentialID == uuid.Nil || receipt.CredentialID == credential || receipt.CommandUUID == uuid.Nil ||
					receipt.Operation != localadmin.OperationRotate || receipt.State != localadmin.StatePending || strings.Contains(strings.ToLower(w.Body.String()), "password") {
					t.Fatalf("rotation = HTTP %d; want a value-free receipt for this enrolment", w.Code)
				}
				x.localAdminProof(t, actor, false)
				assertLocalAdminRefusal(t, post(path+"/rotations", `{}`, rotationKey), http.StatusForbidden, true)
			})

			t.Run("policy save", func(t *testing.T) {
				x.localAdminProof(t, actor, true)
				profile := x.profile(t, "macos", true)
				body := fmt.Sprintf(`{"serverId":%q,"profileUuid":%q,"adminShortName":"fleetadmin","adminFullName":null,"adminHidden":true,"primaryAccount":"standard","rotationIntervalDays":30,"expectedRevision":0}`, server, profile)
				w := post("/api/v1/mdm/ade-local-admin-policies", body, "")
				if role != "owner" {
					assertLocalAdminRefusal(t, w, http.StatusForbidden, false)
				} else if w.Code != http.StatusOK {
					t.Fatalf("policy save = HTTP %d; want 200", w.Code)
				}
			})

			if role == "admin" && !t.Failed() {
				x.exec(t, `UPDATE users SET role='operator' WHERE id=$1`, actor.UserID)
				assertLocalAdminRefusal(t, post(path+"/reveal", revealBody, ""), http.StatusForbidden, false)
				assertLocalAdminRefusal(t, post(path+"/rotations", `{}`, rotationKey), http.StatusForbidden, false)
			}
			if !t.Failed() {
				x.assertLocalAdminPasswordEffects(t, actor, enrolment, credential, receipt, fixturePassword, canUsePasswords)
			}
		})
	}
}

func (x *harness) localAdminOIDCPost(t *testing.T, router http.Handler, actor auth.Session) func(string, string, string) *httptest.ResponseRecorder {
	t.Helper()
	cookies, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(domain string, raw []byte) [sha256.Size]byte {
		return sha256.Sum256(append(append([]byte(domain), 0), raw...))
	}
	token, csrf := digest("brewmdm.session-token/v1", cookies.SessionToken), digest("brewmdm.session-csrf/v1", cookies.CSRFToken)
	x.exec(t, `UPDATE sessions SET token_digest=$2, csrf_digest=$3 WHERE id=$1`, actor.ID, token[:], csrf[:])
	return func(path, body, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		sessionCookie := base64.RawURLEncoding.EncodeToString(cookies.SessionToken)
		csrfCookie := base64.RawURLEncoding.EncodeToString(cookies.CSRFToken)
		r.Header.Set("Cookie", "__Host-brewmdm-session="+sessionCookie+"; __Host-brewmdm-csrf="+csrfCookie)
		r.Header.Set("X-CSRF-Token", csrfCookie)
		r.Header.Set("Origin", localAdminBrowserOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
}

func (x *harness) localAdminProof(t *testing.T, actor auth.Session, current bool) {
	t.Helper()
	x.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp() - CASE WHEN $2 THEN interval '0' ELSE interval '30 minutes' END WHERE id=$1`, actor.ID, current)
}

func assertLocalAdminRefusal(t *testing.T, w *httptest.ResponseRecorder, want int, prompt bool) {
	t.Helper()
	var failure struct {
		Error string `json:"error"`
	}
	if w.Code != want || json.Unmarshal(w.Body.Bytes(), &failure) != nil || (failure.Error == "step-up-required") != prompt || strings.Contains(strings.ToLower(w.Body.String()), `"password"`) {
		t.Errorf("HTTP %d (%s), want %d (in-session prompt: %t) and no password field", w.Code, failure.Error, want, prompt)
	}
}

func (x *harness) assertLocalAdminPasswordEffects(t *testing.T, actor auth.Session, enrolment, credential uuid.UUID, receipt localadmin.Receipt, fixturePassword string, permitted bool) {
	t.Helper()
	var total, revealed, rotated int
	err := x.app.QueryRow(t.Context(), `SELECT count(*),
count(*) FILTER (WHERE event_type='mdm.local-admin.password-revealed' AND actor_user_id=$2 AND data=jsonb_build_object('schemaVersion',1,'credentialId',$3::text,'credentialState','current','generationCurrent',true,'reasonCode','device_recovery','stepUp','fresh-native-owner') AND position($6 in data::text)=0),
count(*) FILTER (WHERE event_type='mdm.local-admin.credential-requested' AND actor_user_id=$2 AND data=jsonb_build_object('schemaVersion',1,'credentialId',$4::text,'operation','rotate','commandUuid',$5::text))
FROM audit_events WHERE subject_id=$1 AND (event_type='mdm.local-admin.password-revealed' OR event_type='mdm.local-admin.credential-requested' AND data->>'operation'='rotate')`, enrolment, actor.UserID, credential.String(), receipt.CredentialID.String(), receipt.CommandUUID.String(), fixturePassword).Scan(&total, &revealed, &rotated)
	if err != nil {
		t.Fatal(err)
	}
	var queued, exact int
	err = x.app.QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE c.command_uuid=$2 AND q.state='queued' AND c.raw_payload=convert_to('BREWMDM-SEALED:SetAutoAdminPassword','UTF8') AND v.id=$3 AND v.requested_by=$4 AND c.requested_by_user_id=$4 AND c.request_authority='device-secrets.reveal' AND v.account_guid=$5 AND v.enrolment_id=q.enrolment_id)
FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id LEFT JOIN mdm_ade_local_admin_custody v ON v.command_id=c.id
WHERE q.enrolment_id=$1 AND c.request_type='SetAutoAdminPassword'`, enrolment, receipt.CommandUUID.String(), receipt.CredentialID, actor.UserID, guid).Scan(&queued, &exact)
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	if permitted {
		want = 1
	}
	if total != 2*want || revealed != want || rotated != want || queued != want || exact != want {
		t.Fatalf("audit total=%d reveal=%d rotation=%d; queued=%d exact sealed target=%d; want %d of each effect", total, revealed, rotated, queued, exact, want)
	}
}
