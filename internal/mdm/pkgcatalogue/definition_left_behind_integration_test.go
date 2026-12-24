package pkgcatalogue_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

type patcherRouteSession struct{ session auth.Session }

func (s patcherRouteSession) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return s.session, nil
}

// listed reads the assignments as the console does.
func (f rolloutFixture) listed(t *testing.T, e uuid.UUID) (mac thirdpartypatcher.AssignmentMac, found bool) {
	t.Helper()
	var snapshot thirdpartypatcher.AssignmentSnapshot
	f.consoleRead(t, "/api/v1/settings/third-party-patcher/app-auto-patch/assignments", http.StatusOK, &snapshot)
	for _, row := range snapshot.Macs {
		if row.EnrolmentID == e.String() {
			return row, true
		}
	}
	return thirdpartypatcher.AssignmentMac{}, false
}

// consoleRead reads one of the patcher's own HTTP routes from a browser session.
func (f rolloutFixture) consoleRead(t *testing.T, path string, status int, into any) {
	t.Helper()
	service, err := thirdpartypatcher.NewService(f.h.ApplicationPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := thirdpartypatcher.LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountThirdPartyPatcherRoutes(router, httpapi.ThirdPartyPatcherRoutesConfig{
		Sessions: patcherRouteSession{f.owner}, Service: service, Limits: limits, ExpectedOrigin: packageOrigin}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(f.ctx, http.MethodGet, path, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	session := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	csrf := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if err := json.Unmarshal(response.Body.Bytes(), into); err != nil || response.Code != status {
		t.Fatalf("%s: HTTP %d %s, %v; want %d", path, response.Code, response.Body, err, status)
	}
}

func (f rolloutFixture) expectLeftBehind(t *testing.T, e uuid.UUID, want bool, when string) {
	t.Helper()
	got, found := f.listed(t, e)
	if got.PatcherLeftBehind != want || want && (!found || got.ObservedInstallation != "independent") {
		t.Fatalf("%s: row = %+v, listed %t; want left behind %t", when, got, found, want)
	}
}

// A patcher that this server sent and no longer gives preferences to manages
// every title it finds, so its Mac keeps saying so until the app is gone.
func TestDefinitionRolloutKeepsShowingAPatcherLeftBehind(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, steps string
		want        bool
	}{
		// Still this server's, or never sent by it.
		{"own patcher", "send accept 160", false},
		{"never sent", "160", false},
		{"refused installer, then the user's own", "send refuse 150", false},
		{"enrolled again, app gone", "send accept 160 authenticate absent", false},
		{"enrolled again, apps not yet reported", "send accept 160 authenticate", false},

		// Left behind.
		{"enrolled again", "send accept 160 authenticate 160", true},
		{"enrolled again before the app was seen", "send accept authenticate 160", true},
		{"claim lost to another build", "send accept 160 150 unassign", true},
		{"claim lost after the window closed", "send accept close absent unassign 160", true},
		{"enrolled again, then consent withdrawn", "send accept 160 authenticate 160 unassign", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			m := &claimMac{rolloutFixture: newRolloutFixture(t)}
			e, assignment, _ := m.filesReady(t)
			m.e, m.assignment, m.preferences = e, assignment, true
			if !strings.HasPrefix(test.steps, "send") {
				// Nothing is sent to a Mac in this case.
				m.withdraw(t, assignment)
			}
			for _, step := range strings.Fields(test.steps) {
				if step == "unassign" {
					m.withdraw(t, assignment)
					for range 4 {
						m.tick(t)
						m.poll(t)
						m.step(t, "later")
					}
					m.tick(t)
					if n := m.count(t, `SELECT count(*) FROM third_party_patcher_enrolment_states WHERE enrolment_id=$1 AND custody='none'`, e); n != 1 {
						t.Fatal("the withdrawal did not let the Mac go")
					}
					continue
				}
				m.step(t, step)
			}
			m.tick(t)
			m.expectLeftBehind(t, e, test.want, test.steps)
			if !test.want {
				return
			}
			// Removing the app clears it.
			m.reports(t, nil)
			m.expectLeftBehind(t, e, false, "after the app was removed")
		})
	}
}

// backgroundTasks has the Mac send a signed status report listing these.
func (f rolloutFixture) backgroundTasks(t *testing.T, e uuid.UUID, tasks ...map[string]any) {
	t.Helper()
	certificate, channel := f.standingSigner(t, e)
	raw, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"services.background-task": append([]map[string]any{}, tasks...)}, "Errors": []any{}, "FullReport": true})
	if err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(f.ctx, e, "script-patcher-test"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(f.ctx, declarative.Request{EnrolmentID: e, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"},
		Endpoint: "status", Data: raw, SignerCertificateDER: certificate.Raw}); err != nil {
		t.Fatal(err)
	}
}

func daemonTask(label, program string) map[string]any {
	return map[string]any{"identifier": uuid.NewString(), "uid": 0, "path": "/Library/LaunchDaemons/" + label + ".plist", "state": "enabled", "type": "daemon",
		"launchd": map[string]any{"label": label, "program": program, "checksum": "00"}}
}

func scriptPatcherTask() map[string]any {
	return daemonTask("xyz.techitout.aap", "/Library/Management/AppAutoPatch/App-Auto-Patch-via-Dialog.zsh")
}

// Installing removes a 3.x script and its settings, and no app list shows it, so
// the Mac's background task report holds it until the script has gone.
func TestDefinitionRolloutHoldsAScriptInstalledPatcher(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.backgroundTasks(t, e, scriptPatcherTask())
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.expect(t, e, "none", "held", pkgcatalogue.RolloutScriptInstallation)
	if n := f.commands(t, e, "InstallProfile") + f.commands(t, e, "InstallEnterpriseApplication"); n != 0 {
		t.Fatalf("%d installs were queued for a Mac with the 3.x script", n)
	}
	if got, _ := f.listed(t, e); got.RolloutReason != pkgcatalogue.RolloutScriptInstallation || got.ObservedInstallation != "independent" || got.PatcherLeftBehind {
		t.Fatalf("the script install is shown as %+v", got)
	}
	// Version 4's helper and a leftover 3.x trigger are not a 3.x install.
	f.backgroundTasks(t, e, daemonTask("xyz.techitout.appAutoPatch.roothelper", "/Applications/App Auto-Patch.app/Contents/MacOS/helper"),
		daemonTask("xyz.techitout.aap.pendingAppsDialogTrigger", "/usr/bin/true"))
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "")
	if n := f.commands(t, e, "InstallProfile"); n != 1 {
		t.Fatalf("preference installs after 3.x was removed = %d, want 1", n)
	}
}

// A 3.x report that arrives after the installer was queued stops it being sent.
func TestDefinitionRolloutKeepsAQueuedInstallerFromAScriptPatcher(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e, _, _ := f.filesReady(t)
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "installer-pending")
	f.backgroundTasks(t, e, scriptPatcherTask())
	f.sendsNoInstall(t, e, "a Mac with the 3.x script")
	f.tick(t)
	f.expect(t, e, "managed", "held", pkgcatalogue.RolloutScriptInstallation)
}

// A Mac can report version 4 and the 3.x script. Nothing more is sent to it, at
// the rollout's visit or at send time, and our preferences can still be withdrawn.
func TestDefinitionRolloutHoldsAManagedMacThatAlsoReportsAScriptPatcher(t *testing.T) {
	t.Parallel()
	m := &claimMac{rolloutFixture: newRolloutFixture(t), preferences: true}
	e, assignment, _ := m.filesReady(t)
	m.e, m.assignment = e, assignment
	for _, step := range strings.Fields("send accept 160") {
		m.step(t, step)
	}
	m.tick(t)
	m.backgroundTasks(t, e, scriptPatcherTask())
	var held bool
	if err := storepkg.WithTx(m.ctx, m.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) (err error) {
		held, err = observation.PatcherHeldTx(m.ctx, tx, e)
		return err
	}); err != nil || !held {
		t.Fatalf("work is held at send time = %t, %v; want held", held, err)
	}
	m.tick(t)
	m.expect(t, e, "managed", "held", pkgcatalogue.RolloutScriptInstallation)

	m.withdraw(t, assignment)
	m.tick(t)
	if n := m.commands(t, e, "RemoveProfile"); n != 0 {
		t.Fatalf("profile removals = %d while this server's patcher is installed", n)
	}
	m.reports(t, nil)
	for range 4 {
		m.tick(t)
		m.poll(t)
		m.step(t, "later")
	}
	m.tick(t)
	m.expect(t, e, "none", "withdrawn", "")
	if m.preferences {
		t.Fatal("the preferences are still on the Mac")
	}
}
