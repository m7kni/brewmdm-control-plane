package pkgcatalogue_test

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/micromdm/plist"
)

// refuses answers an install as a Mac that could not run it. The description is
// the Mac's own text, which no reader may see.
func (f rolloutFixture) refuses(t *testing.T, e uuid.UUID, commandUUID string) {
	t.Helper()
	f.refusesWith(t, e, commandUUID, map[string]any{"ErrorCode": -67050, "ErrorDomain": "NSOSStatusErrorDomain", "LocalizedDescription": "device text"})
}

func (f rolloutFixture) refusesWith(t *testing.T, e uuid.UUID, commandUUID string, chain ...any) {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": "Error", "ErrorChain": append([]any{}, chain...)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Error", CommandUUID: commandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

// expectFailure reads the Mac as the console does, in the assignment list and on
// the device record.
func (f rolloutFixture) expectFailure(t *testing.T, e uuid.UUID, when, reason string, refused bool) {
	t.Helper()
	type row struct {
		EnrolmentID    string `json:"enrolmentId"`
		RolloutReason  string `json:"rolloutReason"`
		RolloutFailure *struct {
			Domain, Code *string
			Reason       string
			At           time.Time
		} `json:"rolloutFailure"`
	}
	var list struct{ Macs []row }
	var device row
	f.consoleRead(t, "/api/v1/settings/third-party-patcher/app-auto-patch/assignments", http.StatusOK, &list)
	f.consoleRead(t, "/api/v1/mdm/enrolments/"+e.String()+"/app-auto-patch", http.StatusOK, &device)
	i := slices.IndexFunc(list.Macs, func(mac row) bool { return mac.EnrolmentID == e.String() })
	if i < 0 {
		t.Fatalf("%s: the assignment list does not show the Mac", when)
	}
	for where, got := range map[string]row{"assignment list": list.Macs[i], "device record": device} {
		if got.RolloutReason != reason {
			t.Fatalf("%s: the %s gives the reason %q, want %q", when, where, got.RolloutReason, reason)
		}
		failure := got.RolloutFailure
		if !refused {
			if failure != nil {
				t.Fatalf("%s: the %s reports a refusal the Mac did not send", when, where)
			}
			continue
		}
		if failure == nil || failure.At.IsZero() || failure.Domain == nil || *failure.Domain != "NSOSStatusErrorDomain" || failure.Code == nil || *failure.Code != "-67050" || strings.Contains(failure.Reason, "device text") {
			t.Fatalf("%s: the %s does not give the Mac's error: %+v", when, where, failure)
		}
	}
}

// replace records the same review again, as a new assignment for the same Mac.
func (f rolloutFixture) replace(t *testing.T, assignment uuid.UUID) {
	t.Helper()
	f.withdraw(t, assignment)
	f.exec(t, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256,reviewed_title_preferences_sha256)
 SELECT gen_random_uuid(),target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,clock_timestamp(),
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256,reviewed_title_preferences_sha256
 FROM third_party_patcher_rollout_assignments WHERE id=$1`, assignment)
}

// A Mac that refuses the definition files keeps saying so, with its own error,
// while the next attempt waits and while it is on its way. Once the attempts are
// used up nothing is sent, until the assignment is replaced.
func TestDefinitionRolloutKeepsShowingRefusedFiles(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	e := f.mac(t, 8191)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.tick(t)
	f.expectFailure(t, e, "before any answer", "", false)
	for attempt := 1; ; attempt++ {
		files, _ := f.sent(t, e)
		f.refuses(t, e, files)
		f.tick(t)
		if attempt == limits.AssignmentAttempts {
			break
		}
		f.expectFailure(t, e, "waiting to send again", "definitions-install-failed", true)
		f.freshInventory(t, e, apps())
		f.tick(t)
		f.expectFailure(t, e, "sent again", "definitions-install-failed", true)
	}
	f.expectFailure(t, e, "attempts used up", "definitions-attempts-exhausted", true)
	f.freshInventory(t, e, apps())
	f.tick(t)
	f.sendsNoInstall(t, e, "used-up attempts")
	f.expectFailure(t, e, "attempts used up, later", "definitions-attempts-exhausted", true)

	f.replace(t, assignment)
	f.tick(t)
	f.expectFailure(t, e, "a new assignment", "", false)
	files, _ := f.sent(t, e)
	f.answered(t, e, files, "Acknowledged")
}

// The same for App Auto-Patch itself. A Mac that accepts it and never lists the
// app has given no error, so the reason says that instead.
func TestDefinitionRolloutKeepsShowingAnInstallerThatFailed(t *testing.T) {
	t.Parallel()
	for name, refused := range map[string]bool{"refused": true, "never seen": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRolloutFixture(t)
			limits, err := pkgcatalogue.LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			reason := map[bool]string{true: "installer-install-failed", false: "installer-not-seen"}[refused]
			e, assignment, token := f.filesReady(t)
			f.tick(t)
			f.expectFailure(t, e, "before any answer", "installer-pending", false)
			for attempt := 1; ; attempt++ {
				installer, _ := f.sent(t, e)
				if refused {
					f.refuses(t, e, installer)
				} else {
					f.answered(t, e, installer, "Acknowledged")
					f.tick(t)
					f.expectFailure(t, e, "being checked", "installer-pending", false)
					f.closeVerificationWindow(t, e)
				}
				f.report(t, token, definitionFixtureReading())
				f.tick(t)
				if attempt == limits.AssignmentAttempts {
					break
				}
				f.expectFailure(t, e, "waiting to send again", reason, refused)
				f.freshInventory(t, e, apps())
				f.tick(t)
				f.report(t, token, definitionFixtureReading())
				f.tick(t)
				f.expectFailure(t, e, "sent again", reason, refused)
			}
			f.expectFailure(t, e, "attempts used up", "installer-attempts-exhausted", refused)
			f.freshInventory(t, e, apps())
			f.tick(t)
			f.report(t, token, definitionFixtureReading())
			f.tick(t)
			f.expectFailure(t, e, "attempts used up, later", "installer-attempts-exhausted", refused)
			f.sendsNoInstall(t, e, "used-up attempts")

			// The replacement sends the files again first, then App Auto-Patch.
			f.replace(t, assignment)
			f.tick(t)
			files, _ := f.sent(t, e)
			f.answered(t, e, files, "Acknowledged")
			f.report(t, token, definitionFixtureReading())
			f.tick(t)
			f.expectFailure(t, e, "a new assignment", "installer-pending", false)
			installer, _ := f.sent(t, e)
			f.answered(t, e, installer, "Acknowledged")
		})
	}
}

// A Mac that refuses without naming an error still shows as a refusal: the
// failure has the server's sentence, and no domain or code. An error outside
// Apple's known domains keeps its code and not the Mac's word for it.
func TestDefinitionRolloutShowsARefusalWithoutAKnownError(t *testing.T) {
	t.Parallel()
	text := func(s string) *string { return &s }
	for name, tc := range map[string]struct {
		chain        []any
		domain, code *string
	}{
		"no error":       {},
		"unknown domain": {[]any{map[string]any{"ErrorCode": 5, "ErrorDomain": strings.Repeat("Ab9", 14) + "ZErrorDomain"}}, text("other"), text("5")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRolloutFixture(t)
			e := f.mac(t, 8191)
			seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
			f.tick(t)
			f.answerInventory(t, e, apps())
			f.tick(t)
			f.applyIgnoreAll(t, e)
			f.tick(t)
			files, _ := f.sent(t, e)
			f.refusesWith(t, e, files, tc.chain...)
			f.tick(t)
			var device struct {
				RolloutReason  string `json:"rolloutReason"`
				RolloutFailure *struct {
					Domain, Code *string
					Reason       string
				} `json:"rolloutFailure"`
			}
			f.consoleRead(t, "/api/v1/mdm/enrolments/"+e.String()+"/app-auto-patch", http.StatusOK, &device)
			got := device.RolloutFailure
			if device.RolloutReason != "definitions-install-failed" || got == nil || got.Reason == "" || !reflect.DeepEqual(got.Domain, tc.domain) || !reflect.DeepEqual(got.Code, tc.code) {
				t.Fatalf("reason %q with the failure %+v", device.RolloutReason, got)
			}
		})
	}
}
