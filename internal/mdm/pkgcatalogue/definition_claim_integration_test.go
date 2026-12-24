package pkgcatalogue_test

import (
	"cmp"
	"crypto/x509"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// claimMac is a Mac that truthfully answers whatever it is sent. The rollout
// sees it only through the real queue, check-in and package routes.
type claimMac struct {
	rolloutFixture
	e, assignment       uuid.UUID
	installer, manifest string
	app                 map[string]any // the patcher on the Mac, or nil
	preferences         bool           // the patcher's profile is on the Mac
	profile             string         // its UUID; the ignore-all one when empty
	installs, profiles  int            // installs sent since the last step
}

// poll answers commands until the server has nothing more to send.
func (m *claimMac) poll(t *testing.T) {
	t.Helper()
	for range 20 {
		reply, err := m.queue.ReportAndNext(m.ctx, m.e, command.Result{Status: "Idle"})
		if err != nil {
			t.Fatal(err)
		}
		if reply.Command == nil {
			return
		}
		id := reply.Command.UUID
		switch reply.Command.RequestType {
		case "InstalledApplicationList":
			body := apps()
			if m.app != nil {
				body = apps(m.app)
			}
			m.answerStandingInventory(t, m.e, body)
		case "InstallProfile":
			m.profiles++
			m.preferences, m.profile = true, installedProfileUUID(t, reply.Body)
			m.answered(t, m.e, id, "Acknowledged")
		case "RemoveProfile":
			m.preferences = false
			m.answered(t, m.e, id, "Acknowledged")
		case "ProfileList":
			list := []any{}
			if m.preferences {
				list = append(list, map[string]any{"PayloadIdentifier": ignoreAllIdentifier, "PayloadUUID": cmp.Or(m.profile, ignoreAllUUID)})
			}
			m.answer(t, m.e, id, map[string]any{"ProfileList": list})
		case "InstallEnterpriseApplication":
			m.installs++
			m.answered(t, m.e, id, "Acknowledged")
		default:
			t.Fatalf("the Mac was sent %s", reply.Command.RequestType)
		}
	}
	t.Fatal("the server kept sending commands")
}

func installedProfileUUID(t *testing.T, body []byte) string {
	t.Helper()
	var install struct {
		Command struct{ Payload []byte }
	}
	var profile struct{ PayloadUUID string }
	if err := plist.Unmarshal(body, &install); err != nil {
		t.Fatal(err)
	}
	if err := plist.Unmarshal(install.Command.Payload, &profile); err != nil || profile.PayloadUUID == "" {
		t.Fatalf("the Mac was sent a profile without a UUID: %v", err)
	}
	return profile.PayloadUUID
}

// reports has the Mac answer a new app inventory query with this patcher. The
// rollout does not visit in between.
func (m *claimMac) reports(t *testing.T, app map[string]any) {
	t.Helper()
	m.app = app
	if _, err := inventory.NewService(m.h.ApplicationPool()).Enqueue(m.ctx, m.owner, m.e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	m.poll(t)
}

func (m *claimMac) optIn(t *testing.T, on bool) {
	t.Helper()
	m.exec(t, `UPDATE runtime_settings SET value=to_jsonb($1::boolean) WHERE key='mdm.appAutoPatch.rolloutOptIn'`, on)
	m.tick(t)
}

func (m *claimMac) step(t *testing.T, name string) {
	t.Helper()
	m.installs, m.profiles = 0, 0
	switch name {
	case "send":
		m.tick(t)
		m.installer, m.manifest = m.sent(t, m.e)
	case "accept":
		m.answered(t, m.e, m.installer, "Acknowledged")
	case "refuse":
		m.answered(t, m.e, m.installer, "Error")
	case "expire":
		m.elapse(t)
		m.exec(t, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, m.installer)
		if parked, err := m.queue.ParkExpired(m.ctx); err != nil || len(parked) != 1 {
			t.Fatalf("parked = %+v, %v; want the installer", parked, err)
		}
	case "close":
		m.closeVerificationWindow(t, m.e)
	case "later":
		m.elapse(t)
	case "visit":
		m.tick(t)
	case "absent":
		m.reports(t, nil)
	case "installing":
		app := patcherApp()
		app["Installing"] = true
		m.reports(t, app)
	case "unversioned":
		app := patcherApp()
		delete(app, "Version")
		m.reports(t, app)
	case "150", "160", "170":
		app := patcherApp()
		app["Version"] = name
		m.reports(t, app)
	case "opt-out":
		m.optIn(t, false)
	case "opt-in":
		m.optIn(t, true)
	case "check-out":
		certificate, channel := m.standingSigner(t, m.e)
		message := mdm.CheckOut{}
		message.UDID = channel
		if err := checkin.NewPostgresService(m.h.ApplicationPool(), nil).CheckOutWithCertificate(m.ctx, &x509.Certificate{Raw: certificate.Raw}, &message); err != nil {
			t.Fatal(err)
		}
	case "authenticate":
		m.preferences = false // macOS removes managed profiles
		m.reenrol(t, m.e)
	default:
		t.Fatalf("unknown step %q", name)
	}
}

// Whose patcher is on the Mac follows only from what this server sent and what
// the Mac then reported. Each case is one path through the claim's state table
// (observation.UpdatePatcherClaimTx). The reviewed installer installs build 160.
//
// A copy that may be the user's is never installed over, never given the
// preferences, and does not hold up a withdrawal. This server's copy keeps its
// preferences for as long as the Mac reports it.
func TestDefinitionRolloutPatcherClaim(t *testing.T) {
	t.Parallel()
	const ours, theirs = "managed", "independent"
	for _, test := range []struct{ steps, want string }{
		// Nothing was sent.
		{"160", theirs},
		{"150", theirs},
		{"authenticate 160", theirs},

		// The installer left, and the Mac has not answered or may still install.
		{"send accept 160", ours},
		{"send accept absent 160", ours},
		{"send accept installing", ours},
		{"send accept unversioned 160", ours},
		{"send accept 150", theirs},
		{"send accept 170", theirs},
		{"send accept 150 160", theirs},

		// The installer settled before the app was seen.
		{"send accept close 160", ours},
		{"send accept absent close 160", ours},
		{"send accept close installing", ours},
		{"send accept close 150", theirs},
		{"send accept close absent 160", theirs},
		{"send refuse 160", theirs},
		{"send refuse installing 160", theirs},
		{"send expire 160", ours},
		{"send expire 150", theirs},
		{"send expire absent 160", theirs},
		{"send opt-out expire 160", ours},

		// The app was seen.
		{"send accept 160 later 160", ours},
		{"send accept 160 150", theirs},
		{"send accept 160 170", theirs},
		{"send accept 160 unversioned", ours},
		{"send accept 160 absent 160", theirs},
		{"send accept 160 opt-out absent opt-in 150", theirs},

		// Authenticate, after which the Mac may have been erased.
		{"send accept 160 authenticate 160", theirs},
		{"send accept authenticate 160", theirs},
		{"send accept 160 authenticate absent 150", theirs},
		{"send accept 160 check-out authenticate 160", theirs},
		{"send accept 160 later absent visit 150 visit authenticate 150", theirs},
		{"send expire later absent visit authenticate 160", theirs},
		{"send accept 160 opt-out authenticate visit opt-in 150", theirs},
	} {
		t.Run(test.steps, func(t *testing.T) {
			t.Parallel()
			m := &claimMac{rolloutFixture: newRolloutFixture(t), preferences: true}
			m.e, m.assignment, _ = m.filesReady(t)
			for _, step := range strings.Fields(test.steps) {
				m.step(t, step)
			}
			m.tick(t)
			if got := m.shown(t, m.e).ObservedInstallation; got != test.want {
				t.Errorf("the patcher on the Mac is shown as %q, want %q", got, test.want)
			}
			m.poll(t)
			m.tick(t)
			if test.want == theirs {
				if m.installs+m.profiles != 0 {
					t.Errorf("a Mac with the user's patcher was sent %d installs and %d profiles", m.installs, m.profiles)
				}
				if m.manifest != "" {
					handler, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, m.service)
					if err != nil {
						t.Fatal(err)
					}
					if response := hostedHTTP(m.ctx, handler, m.manifest, ""); response.Code != http.StatusNotFound {
						t.Errorf("the installer is still served over the user's patcher: HTTP %d", response.Code)
					}
				}
			}
			m.withdraw(t, m.assignment)
			m.tick(t)
			removals := m.commands(t, m.e, "RemoveProfile")
			var refusal string
			if err := m.h.ApplicationPool().QueryRow(m.ctx, `SELECT COALESCE(refusal_code,'') FROM third_party_patcher_enrolment_states WHERE enrolment_id=$1`, m.e).Scan(&refusal); err != nil {
				t.Fatal(err)
			}
			if test.want == ours && removals != 0 {
				t.Errorf("profile removals = %d while the Mac reports this server's patcher", removals)
			}
			if test.want == theirs && refusal == "patcher-installed" {
				t.Error("withdrawal waits for the user's patcher to go")
			}
		})
	}
}

// A refused installer is tried again, but only once a later inventory has shown
// what came of it, and the second one's patcher is this server's.
func TestDefinitionRolloutTriesARefusedInstallerAgain(t *testing.T) {
	t.Parallel()
	m := &claimMac{rolloutFixture: newRolloutFixture(t), preferences: true}
	e, assignment, token := m.filesReady(t)
	m.e, m.assignment = e, assignment
	m.step(t, "send")
	m.step(t, "refuse")
	m.step(t, "later")
	m.report(t, token, definitionFixtureReading())
	m.tick(t)
	m.poll(t)
	m.tick(t)
	m.poll(t)
	if m.installs != 1 {
		t.Fatalf("installers sent after the refusal = %d, want 1", m.installs)
	}
	m.step(t, "160")
	m.tick(t)
	m.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutTitleReviewRequired)
	if got := m.shown(t, e).ObservedInstallation; got != "managed" {
		t.Fatalf("the second installer's patcher is shown as %q", got)
	}
}

// An older copy that this server installed is updated, and stays this server's
// while the newer installer is on its way.
func TestDefinitionRolloutUpdatesItsOwnPatcher(t *testing.T) {
	t.Parallel()
	m := &claimMac{rolloutFixture: newRolloutFixture(t), preferences: true}
	e, assignment, token := m.filesReady(t)
	m.e, m.assignment = e, assignment
	m.step(t, "send")
	// Stand in for the installer of an earlier publication.
	m.exec(t, `UPDATE mdm_enterprise_application_deliveries SET expected_version='150' WHERE enrolment_id=$1 AND definition_delivery_id IS NULL`, e)
	m.step(t, "accept")
	m.step(t, "150")
	m.step(t, "later")
	m.report(t, token, definitionFixtureReading())
	m.step(t, "send")
	m.step(t, "accept")
	m.step(t, "150")
	m.tick(t)
	if got := m.shown(t, e).ObservedInstallation; got != "managed" {
		t.Fatalf("this server's older patcher is shown as %q while it is updated", got)
	}
	m.step(t, "160")
	m.tick(t)
	m.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutTitleReviewRequired)
	if got := m.shown(t, e); got.ObservedInstallation != "managed" || got.InstalledBuild != "160" {
		t.Fatalf("the updated patcher is shown as %q, build %q", got.ObservedInstallation, got.InstalledBuild)
	}
}
