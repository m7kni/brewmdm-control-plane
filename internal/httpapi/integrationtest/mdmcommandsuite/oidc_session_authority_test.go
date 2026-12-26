package mdmcommandsuite

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The OIDC-only composition (#1668) through the shipped router: real routes,
// services and the step-up boundary under RouterConfig.OIDCSessionAuthority.

// oidcSessions signs in every browser session of user, its proof age old, and
// names the connection and identity behind it.
func oidcSessions(t *testing.T, h *testdb.Harness, user string, age time.Duration) (connection, identity string) {
	t.Helper()
	identity = testdb.EnsureIdentity(t.Context(), t, h.MigrationPool(), user).String()
	oidcExec(t, h, `UPDATE sessions SET oidc_identity_id = $2 WHERE user_id = $1`, user, identity)
	oidcAge(t, h, user, age)
	if err := h.MigrationPool().QueryRow(t.Context(), `SELECT connection_id::text FROM oidc_identities WHERE id = $1`, identity).Scan(&connection); err != nil {
		t.Fatal(err)
	}
	return connection, identity
}

// unproveSessions leaves the user's sessions with no provider behind them.
func unproveSessions(t *testing.T, h *testdb.Harness, user string) {
	t.Helper()
	oidcExec(t, h, `UPDATE sessions SET oidc_identity_id = NULL WHERE user_id = $1`, user)
}

func oidcExec(t *testing.T, h *testdb.Harness, sql string, args ...any) {
	t.Helper()
	if _, err := h.MigrationPool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func oidcAge(t *testing.T, h *testdb.Harness, user string, age time.Duration) {
	t.Helper()
	oidcExec(t, h, `UPDATE sessions SET fresh_at = clock_timestamp() - make_interval(secs => $2) WHERE user_id = $1`, user, age.Seconds())
}

func oidcRouter(t *testing.T, config httpapi.RouterConfig) http.Handler {
	t.Helper()
	config.ReleaseVersion, config.Ready, config.OIDCSessionAuthority = "test", mdmProfileOpenAPIReadiness{}, true
	router, err := httpapi.NewRouter(config)
	if err != nil {
		t.Fatal(err)
	}
	return router
}

// refusal is the router's answer: its status and closed error code.
func refusal(response *httptest.ResponseRecorder) (int, string) {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &body)
	return response.Code, body.Error
}

const stepUpRequired = "step-up-required"

func TestOIDCRemoteOperationsRoleAndProofMatrix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role              string
		restart, advanced bool
	}{
		{"owner", true, true},
		{"admin", true, true},
		{"operator", true, false},
		{"auditor", false, false},
	} {
		t.Run(tc.role, func(t *testing.T) {
			_, token, csrf, h := remoteOperationsRouter(t, tc.role)
			pool := h.ApplicationPool()
			var actor string
			if err := pool.QueryRow(t.Context(), `SELECT user_id FROM sessions`).Scan(&actor); err != nil {
				t.Fatal(err)
			}
			oidcSessions(t, h, actor, 30*time.Minute)
			oidcExec(t, h, `UPDATE mdm_enrolments SET supervised=true`)
			const enrolmentID = "33333333-3333-4333-8333-333333333333"
			reads, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
			if err != nil {
				t.Fatal(err)
			}
			sessions := auth.NewStore(pool)
			router := oidcRouter(t, httpapi.RouterConfig{
				MDMDevices:          &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20},
				MDMRemoteOperations: &httpapi.MDMRemoteOperationsRoutesConfig{Sessions: sessions, Service: remoteops.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
			})
			assertPowerPreview := func(t *testing.T, canRestart bool, refusal string) {
				t.Helper()
				request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+enrolmentID, nil, token, csrf)
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				var detail deviceread.EnrolmentDetail
				if err := json.Unmarshal(response.Body.Bytes(), &detail); response.Code != http.StatusOK || err != nil ||
					detail.Enrolment.EnrolmentID != enrolmentID || detail.Enrolment.Platform == nil || *detail.Enrolment.Platform != "macos" ||
					detail.Enrolment.Correlation != "pending" {
					t.Fatalf("uncorrelated Mac enrolment preview = HTTP %d %s, err=%v", response.Code, response.Body, err)
				}
				var restart, shutdown bool
				for _, item := range detail.Actions {
					switch item.Action {
					case "restart":
						restart = true
						if item.Available != canRestart || (canRestart && item.Reason != nil) ||
							(!canRestart && (item.Reason == nil || !strings.Contains(*item.Reason, refusal))) {
							t.Errorf("Mac restart offer = %+v, want available=%t or refusal containing %q", item, canRestart, refusal)
						}
					case "shutdown":
						shutdown = true
						canShutdown := canRestart && tc.advanced
						shutdownRefusal := refusal
						if !tc.advanced {
							shutdownRefusal = "permission"
						}
						if item.Available != canShutdown || (canShutdown && item.Reason != nil) ||
							(!canShutdown && (item.Reason == nil || !strings.Contains(*item.Reason, shutdownRefusal))) {
							t.Errorf("Mac shutdown offer = %+v, want available=%t or refusal containing %q", item, canShutdown, shutdownRefusal)
						}
					}
				}
				if !restart || !shutdown {
					t.Fatalf("required power actions missing from %v", detail.Actions)
				}
			}
			effects := 0
			send := func(t *testing.T, command, key, path string, want int, stepUp bool) *httptest.ResponseRecorder {
				t.Helper()
				body := `{"command":"` + command + `"}`
				if command == "UnlockUserAccount" || command == "DeleteUser" {
					body = `{"command":"` + command + `","userName":"fixture-account"}`
				}
				request := remoteOperationRequest(token, csrf, body, key)
				if path != "" {
					request.URL.Path = path
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				status, cause := refusal(response)
				if status != want || (cause == stepUpRequired) != stepUp {
					t.Fatalf("%s: HTTP %d (%s), want %d (step-up=%t)", command, status, response.Body, want, stepUp)
				}
				return response
			}
			assertQueued := func(t *testing.T, command string, response *httptest.ResponseRecorder) {
				t.Helper()
				var receipt remoteops.Receipt
				if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.Command != command || receipt.State != "queued" || receipt.EnrolmentID.String() != enrolmentID {
					t.Fatalf("unexpected receipt: %s (%v)", response.Body, err)
				}
				var audited int
				if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested' AND actor_user_id=$1 AND subject_id=$2 AND data->>'commandUuid'=$3 AND data->>'command'=$4`, actor, receipt.EnrolmentID, receipt.CommandUUID.String(), command).Scan(&audited); err != nil || audited != 1 {
					t.Fatalf("matching audit events=%d, err=%v", audited, err)
				}
				effects++
				assertRemoteEffects(t, h, effects)
			}
			t.Run("restart without step-up", func(t *testing.T) {
				assertPowerPreview(t, tc.restart, "permission")
				assertRemoteEffects(t, h, 0)
				want := http.StatusForbidden
				if tc.restart {
					want = http.StatusAccepted
				}
				response := send(t, "RestartDevice", "routine-restart-0001", "", want, false)
				if tc.restart {
					assertQueued(t, "RestartDevice", response)
				}
			})
			for _, command := range []string{"ShutDownDevice", "EnableRemoteDesktop", "DisableRemoteDesktop", "UnlockUserAccount", "DeleteUser"} {
				t.Run(command, func(t *testing.T) {
					key := "remote-matrix-" + command
					oidcAge(t, h, actor, 30*time.Minute)
					send(t, command, key, "", http.StatusForbidden, tc.advanced)
					assertRemoteEffects(t, h, effects)
					oidcAge(t, h, actor, 0)
					want := http.StatusForbidden
					if tc.advanced {
						want = http.StatusAccepted
					}
					response := send(t, command, key, "", want, false)
					if tc.advanced {
						assertQueued(t, command, response)
						oidcAge(t, h, actor, 30*time.Minute)
						send(t, command, key, "", http.StatusForbidden, true)
					}
					assertRemoteEffects(t, h, effects)
				})
			}
			if tc.restart {
				send(t, "RestartDevice", "routine-missing-target", "/api/v1/mdm/enrolments/"+uuid.NewString()+"/remote-operations", http.StatusConflict, false)
			}
			if tc.role != "owner" && tc.role != "admin" {
				send(t, "DeviceConfigured", "release-reserved-0001", "", http.StatusForbidden, false)
			}
			if tc.restart {
				t.Run("power without issued right", func(t *testing.T) {
					oidcAge(t, h, actor, 0)
					oidcExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=1`)
					assertPowerPreview(t, false, "access rights")
					send(t, "RestartDevice", "no-restart-right-001", "", http.StatusBadRequest, false)
					if tc.advanced {
						send(t, "ShutDownDevice", "no-shutdown-right-001", "", http.StatusBadRequest, false)
					}
					assertRemoteEffects(t, h, effects)
				})
			}
			if tc.role == "admin" {
				// An existing receipt is not authority after the database role changes.
				oidcExec(t, h, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, actor)
				send(t, "RestartDevice", "routine-restart-0001", "", http.StatusForbidden, false)
			}
			assertRemoteEffects(t, h, effects)
		})
	}
}

func TestOIDCDestructiveCommandStepUpPolicy(t *testing.T) {
	t.Parallel()
	for role, permitted := range map[string]bool{"owner": true, "admin": true, "operator": false, "auditor": false} {
		t.Run(role, func(t *testing.T) {
			f := newDestructiveRouteFixture(t, role)
			oidcSessions(t, f.h, f.user, 30*time.Minute)
			f.router = oidcRouter(t, httpapi.RouterConfig{MDMDestructive: &httpapi.MDMDestructiveRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: destructive.NewService(f.h.ApplicationPool(), audit.NewPostgresAppender(), nil), ExpectedOrigin: ownerEnrollmentTestOrigin}})
			const (
				clearBody = `{"command":"ClearPasscode","confirmation":"CLEAR PASSCODE ` + destructiveEnrolment + `"` + browserSerialField + `}`
				lockKey   = "oidc-policy-lock-0001"
				eraseKey  = "oidc-policy-erase-001"
				clearKey  = "oidc-policy-clear-001"
			)
			assertPost := func(body, key string, want int, prompt bool, effects int) *httptest.ResponseRecorder {
				t.Helper()
				response := f.post(t, body, key)
				code, cause := refusal(response)
				if code != want || (cause == stepUpRequired) != prompt {
					t.Fatalf("%s: HTTP %d %q, want %d (step-up=%t)", key, code, cause, want, prompt)
				}
				var commands, queued, receipts, audits int
				err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT
					(SELECT count(*) FROM mdm_commands),
					(SELECT count(*) FROM mdm_enrolment_queue WHERE state='queued'),
					(SELECT count(*) FROM mdm_remote_operation_receipts WHERE actor_user_id=$1),
					(SELECT count(*) FROM audit_events WHERE actor_user_id=$1 AND event_type='mdm.destructive-command.requested')`,
					f.user).Scan(&commands, &queued, &receipts, &audits)
				if err != nil || commands != effects || queued != effects || receipts != effects || audits != effects {
					t.Fatalf("%s: commands=%d queued=%d receipts=%d audits=%d, want %d each (err=%v)", key, commands, queued, receipts, audits, effects, err)
				}
				return response
			}
			assertPost(destructiveBrowserEraseBody, eraseKey, http.StatusForbidden, permitted, 0)
			assertPost(clearBody, clearKey, http.StatusForbidden, permitted, 0)
			if !permitted {
				assertPost(destructiveBrowserLockBody, lockKey, http.StatusForbidden, false, 0)
				oidcAge(t, f.h, f.user, 0)
				assertPost(destructiveBrowserLockBody, lockKey, http.StatusForbidden, false, 0)
				assertPost(destructiveBrowserEraseBody, eraseKey, http.StatusForbidden, false, 0)
				assertPost(clearBody, clearKey, http.StatusForbidden, false, 0)
				return
			}

			assertPost(`{"command":"DeviceLock","confirmation":"wrong"`+browserSerialField+`}`, lockKey, http.StatusBadRequest, false, 0)
			lock := assertPost(destructiveBrowserLockBody, lockKey, http.StatusAccepted, false, 1)
			var receipt destructive.Receipt
			if err := json.Unmarshal(lock.Body.Bytes(), &receipt); err != nil || receipt.Command != destructive.CommandDeviceLock || receipt.State != "queued" || receipt.EnrolmentID.String() != destructiveEnrolment {
				t.Fatalf("Lock receipt = %s, err=%v", lock.Body, err)
			}
			if replay := assertPost(destructiveBrowserLockBody, lockKey, http.StatusAccepted, false, 1); replay.Body.String() != lock.Body.String() {
				t.Fatal("Lock did not replay its original receipt")
			}
			oidcAge(t, f.h, f.user, 0)
			assertPost(destructiveBrowserEraseBody, eraseKey, http.StatusAccepted, false, 2)
			// A fresh proof gets as far as eligibility. The fixture has no UnlockToken.
			assertPost(clearBody, clearKey, http.StatusBadRequest, false, 2)
			oidcAge(t, f.h, f.user, 30*time.Minute)
			assertPost(destructiveBrowserEraseBody, eraseKey, http.StatusForbidden, true, 2)
			// A receipt cannot be replayed after the session loses its role authority.
			oidcExec(t, f.h, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, f.user)
			assertPost(destructiveBrowserLockBody, lockKey, http.StatusForbidden, false, 2)
		})
	}
}

// retiredAssertionBody is a reveal in the shape of the retired per-reveal
// passkey ceremony.
const retiredAssertionBody = `{"reasonCode":"device_recovery","challengeId":"6b1f0a52-0d5e-4b8c-9a51-0c1d3f0e7a11","response":{"id":"AA","type":"public-key"}}`

// FileVault recovery keys reveal on the shared window only: several audited
// reveals on one proof, no per-reveal challenge or assertion form, and an aged
// proof, a missing capability, a wrong reason or an unproved session reveals
// nothing.
func TestOIDCFileVaultRevealRunsOnTheSharedWindowAlone(t *testing.T) {
	t.Parallel()
	for role, permitted := range map[string]bool{"owner": true, "admin": true, "operator": false, "auditor": false} {
		t.Run(role, func(t *testing.T) {
			f := newFVRevealFixture(t, role)
			service := filevault.NewRevealService(f.h.ApplicationPool(), f.manager)
			f.router = oidcRouter(t, httpapi.RouterConfig{MDMFileVaultReveal: &httpapi.MDMFileVaultRevealRoutesConfig{Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}})
			const body = `{"reasonCode":"device_recovery"}`
			reveal := func() *httptest.ResponseRecorder { return f.post(t, fvRevealDevice, "reveal", body) }
			refuse := func(name string, response *httptest.ResponseRecorder, prompt bool, reveals int) {
				t.Helper()
				code, cause := refusal(response)
				if code < 400 || (cause == stepUpRequired) != prompt || strings.Contains(response.Body.String(), fvRevealSentinel) || f.reveals(t) != reveals {
					t.Fatalf("%s = %d %q, reveals=%d; want prompt=%t reveals=%d", name, code, cause, f.reveals(t), prompt, reveals)
				}
			}
			// A session of the same user that no provider proved holds no authority.
			unproveSessions(t, f.h, f.user.String())
			refuse("unproved session", reveal(), false, 0)

			_, identity := oidcSessions(t, f.h, f.user.String(), 30*time.Minute)
			refuse("aged proof", reveal(), permitted, 0)
			oidcAge(t, f.h, f.user.String(), 0)
			if !permitted {
				refuse("missing capability", reveal(), false, 0)
				return
			}
			for attempt := 1; attempt <= 2; attempt++ {
				requireRevealedSentinel(t, reveal(), fvRevealDevice)
				if f.reveals(t) != attempt {
					t.Fatalf("after reveal %d audits = %d", attempt, f.reveals(t))
				}
			}
			if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed' AND actor_user_id=$1`, f.user); n != 2 {
				t.Fatalf("reveals attributed to the actor = %d", n)
			}
			refuse("unknown reason", f.post(t, fvRevealDevice, "reveal", `{"reasonCode":"curiosity"}`), false, 2)
			refuse("unknown device", f.post(t, "no-such-device", "reveal", body), false, 2)
			// The per-reveal ceremony does not exist here, in either half.
			refuse("assertion", f.post(t, fvRevealDevice, "reveal", retiredAssertionBody), false, 2)
			refuse("challenge", f.post(t, fvRevealDevice, "reveal-challenge", body), false, 2)
			// Transactional audit: a reveal whose audit cannot commit reveals nothing.
			f.exec(t, `ALTER TABLE audit_events ADD CONSTRAINT refuse_reveal CHECK (event_type <> 'mdm.filevault.prk-revealed') NOT VALID`)
			refuse("unauditable reveal", reveal(), false, 2)
			f.exec(t, `ALTER TABLE audit_events DROP CONSTRAINT refuse_reveal`)
			requireRevealedSentinel(t, reveal(), fvRevealDevice)
			f.exec(t, `UPDATE oidc_identities SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1`, identity)
			refuse("ended identity", reveal(), false, 3)
		})
	}
}

// The Activation Lock bypass code reveals on the shared window alone under the
// OIDC-only composition (#1668 AC1 and AC3, the half #1664 supplies): an
// elevated Owner or Admin reveals several times on one identity-provider proof,
// each reveal audited as a window reveal and attributed to the actor. An aged
// proof is prompted and reveals nothing, a missing capability, an unproved
// session, an ended identity and an audit that cannot commit reveal nothing,
// and neither half of the per-reveal ceremony exists.
func TestOIDCActivationLockRevealRunsOnTheSharedWindowAlone(t *testing.T) {
	t.Parallel()
	for role, permitted := range map[string]bool{"owner": true, "admin": true, "operator": false, "auditor": false} {
		t.Run(role, func(t *testing.T) {
			f := newActivationLockFixture(t, role, true)
			f.router = oidcRouter(t, httpapi.RouterConfig{MDMActivationLock: &httpapi.MDMActivationLockRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: f.service, ExpectedOrigin: ownerEnrollmentTestOrigin}})
			refuse := func(name string, response *httptest.ResponseRecorder, prompt bool, reveals int) {
				t.Helper()
				code, cause := refusal(response)
				if code < 400 || (cause == stepUpRequired) != prompt || strings.Contains(response.Body.String(), activationLockSentinel) || f.reveals(t) != reveals {
					t.Fatalf("%s = %d %q, reveals=%d; want prompt=%t reveals=%d", name, code, cause, f.reveals(t), prompt, reveals)
				}
			}
			reveal := func() *httptest.ResponseRecorder {
				response, _ := f.windowReveal(t, activationLockWindowBody)
				return response
			}

			// A session no provider proved holds no authority.
			unproveSessions(t, f.h, f.user.String())
			refuse("unproved session", reveal(), false, 0)

			_, identity := oidcSessions(t, f.h, f.user.String(), 30*time.Minute)
			refuse("aged proof", reveal(), permitted, 0)
			oidcAge(t, f.h, f.user.String(), 0)
			if !permitted {
				refuse("missing capability", reveal(), false, 0)
				return
			}
			for attempt := 1; attempt <= 2; attempt++ {
				response := reveal()
				if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), activationLockSentinel) || response.Header().Get("Cache-Control") != "no-store" || f.reveals(t) != attempt {
					t.Fatalf("window reveal %d = %d audits=%d %s", attempt, response.Code, f.reveals(t), response.Body)
				}
			}
			if n := f.scalar(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed' AND actor_user_id=$1 AND subject_id=$2 AND data->>'reasonCode'='device_recovery' AND data->>'stepUp'='step-up-window'`, f.user, activationLockEnrolment); n != 2 {
				t.Fatalf("reveals attributed to the actor on the window = %d, want 2", n)
			}
			refuse("unknown reason", f.post(t, revealPath, `{"reasonCode":"curiosity"}`, ""), false, 2)
			// The per-reveal ceremony does not exist here, in either half.
			refuse("assertion", f.post(t, revealPath, retiredAssertionBody, ""), false, 2)
			refuse("challenge", f.post(t, revealPath+"-challenge", `{"reasonCode":"device_recovery"}`, ""), false, 2)
			// Transactional audit: a reveal whose audit cannot commit reveals nothing.
			f.exec(t, `ALTER TABLE audit_events ADD CONSTRAINT refuse_reveal CHECK (event_type <> 'mdm.activation-lock.bypass-code-revealed') NOT VALID`)
			refuse("unauditable reveal", reveal(), false, 2)
			f.exec(t, `ALTER TABLE audit_events DROP CONSTRAINT refuse_reveal`)
			if response := reveal(); response.Code != http.StatusOK || f.reveals(t) != 3 {
				t.Fatalf("reveal after the audit recovered = %d audits=%d", response.Code, f.reveals(t))
			}
			f.exec(t, `UPDATE oidc_identities SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1`, identity)
			refuse("ended identity", reveal(), false, 3)
		})
	}
}

// Routine Owner authoring runs on a session signed in half an hour ago, with
// no prompt; a session no provider proved is refused.
func TestOIDCRoutineAuthoringRunsThirtyMinutesAfterSignIn(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	config := httpapi.RouterConfig{MDMSettingsCommands: &httpapi.MDMSettingsCommandsRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: settings.NewService(h.ApplicationPool(), audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin}}
	prospective := oidcRouter(t, config)
	const body = `{"command":"Settings","item":"DataRoaming","enabled":true}`
	var user string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT user_id::text FROM sessions`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	unproveSessions(t, h, user)
	if code, cause := refusal(settingsSend(prospective, token, csrf, body, "oidc-routine-local-000001")); code < 400 || cause == stepUpRequired {
		t.Fatalf("unproved session = %d %q", code, cause)
	}
	assertSettingsEffects(t, h, 0)
	oidcSessions(t, h, user, 30*time.Minute)
	if response := settingsSend(prospective, token, csrf, body, "oidc-routine-aged-0000001"); response.Code != http.StatusAccepted {
		t.Fatalf("routine authoring 30 minutes after sign-in = %d %s", response.Code, response.Body)
	}
	assertSettingsEffects(t, h, 1)
	// A router that does not select the composition follows the same rule (#1670).
	if response := settingsSend(router, token, csrf, body, "oidc-routine-default-0001"); response.Code != http.StatusAccepted {
		t.Fatalf("default composition 30 minutes after sign-in = %d %s", response.Code, response.Body)
	}
	assertSettingsEffects(t, h, 2)
	oidcExec(t, h, `UPDATE access_assignments SET role = 'auditor' WHERE user_id= $1`, user)
	if code, cause := refusal(settingsSend(prospective, token, csrf, body, "oidc-routine-denied-00001")); code < 400 || cause == stepUpRequired {
		t.Fatalf("auditor = %d %q, want an unprompted refusal", code, cause)
	}
	assertSettingsEffects(t, h, 2)
}

func TestOIDCMobileSettingsRoleAndIssuedRights(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ role, model string }{
		{"owner", "iPhone"}, {"admin", "iPad"}, {"operator", "iPhone"}, {"auditor", "iPad"},
	} {
		t.Run(tc.role, func(t *testing.T) {
			h := startLedgerSchemaHarness(t)
			pool := h.ApplicationPool()
			provider := newOIDCOnlyProvider(t)
			console := startupOIDCTestConsole(t, h, provider, true)
			browser := &oidcOnlyBrowser{t: t, console: console, cookies: map[string]*http.Cookie{}}
			var actor string
			if tc.role == "owner" {
				if code := browser.signIn(provider, "break-glass-subject", true); code != http.StatusSeeOther {
					t.Fatalf("Owner sign-in = %d, want 303", code)
				}
				actor, _ = browser.session(h, true, true)["userId"].(string)
				if actor == "" {
					t.Fatal("Owner session did not identify its actor")
				}
			} else {
				actor = uuid.NewString()
				subject := "settings-" + tc.role
				oidcExec(t, h, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, actor, tc.role)
				oidcExec(t, h, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
					SELECT id, issuer, $2, $1 FROM oidc_connections WHERE state = 'active'`, actor, subject)
				if code := browser.signIn(provider, subject, nil); code != http.StatusSeeOther {
					t.Fatalf("sign-in = %d, want 303", code)
				}
				if view := browser.session(h, tc.role == "admin", tc.role == "admin"); view["role"] != tc.role || view["userId"] != actor {
					t.Fatalf("session did not identify the %s actor", tc.role)
				}
			}
			oidcAge(t, h, actor, 30*time.Minute)
			if elevation := browser.api(http.MethodGet, "/api/v1/session/step-up"); elevation.Code != http.StatusOK || !strings.Contains(elevation.Body.String(), `"elevatedUntil":null,"method":"identity-provider"`) {
				t.Fatalf("expected an unelevated OIDC session, status %d", elevation.Code)
			}
			oidcExec(t, h, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family)
				VALUES ('settings-device', 'iOS', '26.0', 'ios', $1)`, tc.model)
			oidcExec(t, h, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised)
				VALUES ($1, 'settings-device', 'settings-device', 'device', 'com.apple.mgmt.test', 'magic', 'aa', true, 1, true)`, settingsTestEnrolment)
			oidcExec(t, h, `INSERT INTO mdm_issued_access_rights (enrolment_id, rights_mask) VALUES ($1, 8191)`, settingsTestEnrolment)
			// Startup and sign-in write their own audit outbox rows before any Settings request.
			var signInOutbox int
			if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded'`).Scan(&signInOutbox); err != nil {
				t.Fatal(err)
			}
			path := "/api/v1/mdm/enrolments/" + settingsTestEnrolment
			read := func() *deviceread.EnrolmentSettingsCommands {
				t.Helper()
				response := browser.api(http.MethodGet, path)
				var detail deviceread.EnrolmentDetail
				if err := json.Unmarshal(response.Body.Bytes(), &detail); err != nil || response.Code != http.StatusOK {
					t.Fatalf("enrolment read: HTTP %d, decode error = %v", response.Code, err)
				}
				return detail.SettingsCommands
			}
			send := func(body, key string, want int) *httptest.ResponseRecorder {
				t.Helper()
				response := browser.send(http.MethodPost, path+"/settings-commands", "same-origin", "cors", func(request *http.Request) {
					request.Body = io.NopCloser(strings.NewReader(body))
					request.ContentLength = int64(len(body))
					request.Header.Set("Idempotency-Key", key)
				})
				if code, cause := refusal(response); code != want || cause == stepUpRequired {
					t.Fatalf("Settings POST: HTTP %d, want %d without step-up (step-up=%t)", code, want, cause == stepUpRequired)
				}
				return response
			}
			const key = "mobile-settings-authority-01"
			want := http.StatusAccepted
			if tc.role == "auditor" {
				want = http.StatusForbidden
			}
			response := send(settingsTestBody, key, want)
			if tc.role == "auditor" {
				if read() != nil {
					t.Fatal("Auditor received Settings offers")
				}
				assertSettingsEffectsWithOutboxBaseline(t, h, 0, signInOutbox)
				return
			}
			assertRoamingOffer := func(available bool) {
				t.Helper()
				offers := read()
				if offers == nil {
					t.Fatal("no mobile Settings offers")
				}
				var roaming *deviceread.EnrolmentAction
				for _, item := range offers.Actions {
					if item.Action == "data-roaming" {
						roaming = &item
					}
					if tc.role != "owner" && tc.role != "admin" && (item.Action == "refresh-cellular-plans" || item.Action == "clear-restrictions-password") {
						t.Fatalf("reserved command offered: %v", item)
					}
				}
				if roaming == nil || roaming.Available != available {
					t.Fatalf("roaming offer=%+v, want available=%t", roaming, available)
				}
			}
			assertRoamingOffer(true)
			var receipt settings.Receipt
			if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.State != "queued" || receipt.Item == nil || *receipt.Item != settings.ItemDataRoaming || receipt.EnrolmentID.String() != settingsTestEnrolment {
				t.Fatalf("unexpected receipt: %s (%v)", response.Body, err)
			}
			var audited int
			if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.settings-command.requested' AND actor_user_id=$1 AND subject_id=$2 AND data->>'commandUuid'=$3 AND data->>'item'='DataRoaming'`, actor, receipt.EnrolmentID, receipt.CommandUUID.String()).Scan(&audited); err != nil || audited != 1 {
				t.Fatalf("actor-attributed audits=%d, err=%v", audited, err)
			}
			for _, mask := range []int{8191 - 2048, 8191 - 32} {
				oidcExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=$1`, mask)
				assertRoamingOffer(false)
				send(settingsTestBody, key, http.StatusBadRequest)
			}
			oidcExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191`)
			if tc.role != "owner" && tc.role != "admin" {
				send(`{"command":"ClearRestrictionsPassword","confirmation":"`+settings.ConfirmationPhrase(receipt.EnrolmentID)+`"}`, uuid.NewString(), http.StatusForbidden)
				send(`{"command":"RefreshCellularPlans","esimServerUrl":"https://carrier.example.test"}`, uuid.NewString(), http.StatusForbidden)
				oidcExec(t, h, `UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS'`)
				if read() != nil {
					t.Fatal("Mac Settings offers widened")
				}
				send(`{"command":"Settings","item":"DeviceName","deviceName":"Fixture Mac"}`, uuid.NewString(), http.StatusForbidden)
				oidcExec(t, h, `UPDATE mdm_devices SET platform='ios',model_family=$1,operating_system='iOS'`, tc.model)
				oidcExec(t, h, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, actor)
				send(settingsTestBody, key, http.StatusForbidden)
			}
			assertSettingsEffectsWithOutboxBaseline(t, h, 1, signInOutbox)
		})
	}
}

// Device revocation through its real route is routine (owner decision P4): a
// live OIDC Owner or Admin revokes at any proof age, its terminal state and audit in
// one transaction. Every other actor changes nothing.
func TestOIDCOwnerRevokesADeviceAtAnyProofAge(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	store := auth.NewStore(h.ApplicationPool())
	router := oidcRouter(t, httpapi.RouterConfig{OwnerRevocation: &httpapi.OwnerRevocationRoutesConfig{
		Sessions: store, Service: device.NewOwnerRevocationService(h.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(h.ApplicationPool())), ExpectedOrigin: ownerEnrollmentTestOrigin,
	}})
	marker := byte(0x10)
	actor := func(role string) (string, []byte, []byte) {
		t.Helper()
		marker++
		user := uuid.NewString()
		token, csrf := bytes.Repeat([]byte{marker}, 32), bytes.Repeat([]byte{marker + 0x80}, 32)
		tokenDigest, csrfDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
		oidcExec(t, h, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
		oidcExec(t, h, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, uuid.New(), user, tokenDigest[:], csrfDigest[:])
		return user, token, csrf
	}
	endpoint := func() string {
		t.Helper()
		id := uuid.NewString()
		oidcExec(t, h, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1::uuid,'Revocation endpoint '||$1::uuid::text,'test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, id, uuid.New())
		oidcExec(t, h, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',clock_timestamp())`, uuid.New(), id, []byte("key-"+id))
		return id
	}
	status := func(id string) (value string) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT status FROM managed_endpoints WHERE id=$1`, id).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	audits := func(user, id string) (n int) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='device.authority.revoked' AND actor_user_id=$1 AND subject_id=$2`, user, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	revoke := func(token, csrf []byte, id string) (int, string) {
		request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/devices/"+id+"/revoke", bytes.NewBufferString(`{}`), token, csrf)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", "oidc-revocation-"+id)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return refusal(response)
	}
	owner, ownerToken, ownerCSRF := actor("owner")
	_, identity := oidcSessions(t, h, owner, 0)
	for _, age := range []time.Duration{0, 30 * time.Minute} {
		oidcAge(t, h, owner, age)
		id := endpoint()
		if code, cause := revoke(ownerToken, ownerCSRF, id); code != http.StatusOK || status(id) != "revoked" || audits(owner, id) != 1 {
			t.Fatalf("Owner aged %s = %d %q, status=%s audits=%d", age, code, cause, status(id), audits(owner, id))
		}
	}
	refused := func(name, user string, token, csrf []byte) {
		t.Helper()
		id := endpoint()
		if code, cause := revoke(token, csrf, id); code < 400 || cause == stepUpRequired || status(id) != "active" || audits(user, id) != 0 {
			t.Errorf("%s = %d %q, status=%s audits=%d; want an unprompted refusal with no effect", name, code, cause, status(id), audits(user, id))
		}
	}
	local, localToken, localCSRF := actor("owner")
	refused("unproved Owner", local, localToken, localCSRF)
	admin, token, csrf := actor("admin")
	oidcSessions(t, h, admin, 30*time.Minute)
	id := endpoint()
	if code, cause := revoke(token, csrf, id); code != http.StatusOK || status(id) != "revoked" || audits(admin, id) != 1 {
		t.Fatalf("Admin = %d %q, status=%s audits=%d", code, cause, status(id), audits(admin, id))
	}
	for _, role := range []string{"operator", "auditor"} {
		user, token, csrf := actor(role)
		oidcSessions(t, h, user, 0)
		refused(role, user, token, csrf)
	}
	gone, goneToken, goneCSRF := actor("owner")
	oidcSessions(t, h, gone, 0)
	oidcExec(t, h, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE user_id = $1`, gone)
	refused("revoked session", gone, goneToken, goneCSRF)
	oidcExec(t, h, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identity)
	refused("ended identity", owner, ownerToken, ownerCSRF)
}
