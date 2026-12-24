package audit_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// An elevation end always names a user and a session at a UTC instant.
func TestSessionElevationEndedRefusesAnIncompleteFact(t *testing.T) {
	t.Parallel()
	user, session, at := uuid.New(), uuid.New(), time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	if _, err := audit.NewSessionElevationEnded(user, session, at); err != nil {
		t.Fatalf("complete fact refused: %v", err)
	}
	for name, build := range map[string]func() (audit.Entry, error){
		"no user":    func() (audit.Entry, error) { return audit.NewSessionElevationEnded(uuid.Nil, session, at) },
		"no session": func() (audit.Entry, error) { return audit.NewSessionElevationEnded(user, uuid.Nil, at) },
		"no time":    func() (audit.Entry, error) { return audit.NewSessionElevationEnded(user, session, time.Time{}) },
		"local time": func() (audit.Entry, error) {
			return audit.NewSessionElevationEnded(user, session, at.In(time.FixedZone("test", 3600)))
		},
	} {
		if entry, err := build(); err == nil || entry != nil {
			t.Errorf("%s: entry=%v err=%v", name, entry, err)
		}
	}
}

// A bypass-code reveal records one of the two step-ups that can authorise it.
func TestActivationLockRevealAuditAdmitsOnlyTheClosedStepUps(t *testing.T) {
	t.Parallel()
	at := time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	for stepUp, want := range map[string]bool{
		audit.MDMSecretRevealStepUpPerRevealAssertion: true,
		audit.MDMSecretRevealStepUpWindow:             true,
		"":                                            false,
		"fresh-native-owner":                          false,
	} {
		_, err := audit.NewMDMActivationLockBypassRevealed(uuid.New(), uuid.New(), uuid.New(), uuid.NullUUID{}, true, "other", stepUp, at)
		if (err == nil) != want {
			t.Errorf("step-up %q err=%v, want admitted=%t", stepUp, err, want)
		}
	}
}
