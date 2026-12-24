package appsbooks

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// Only the bound install's own outcome moves a request. An app that the Mac
// reports installed is awaiting confirmation until the evidence is recorded.
func TestStoreRequestStateFollowsItsOwnInstall(t *testing.T) {
	t.Parallel()
	asked := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	earlier, later := asked.Add(-time.Minute), asked.Add(time.Minute)
	bound, held := uuid.New(), patcherTitleHeld
	for name, test := range map[string]struct {
		facts   storeRequestFacts
		install *AssignmentInstall
		state   string
		reason  string
		busy    bool
	}{
		"no install yet":             {storeRequestFacts{sameMac: true, offered: true}, nil, StoreRequestQueued, "", true},
		"left the group, not ended":  {storeRequestFacts{sameMac: true}, nil, StoreRequestQueued, "", false},
		"ended before its install":   {storeRequestFacts{sameMac: true, offered: true, closed: true}, nil, StoreRequestFailed, storeFailureWithdrawn, false},
		"assignment removed":         {storeRequestFacts{sameMac: true, removed: true}, nil, StoreRequestFailed, storeFailureWithdrawn, false},
		"held before its install":    {storeRequestFacts{sameMac: true, offered: true}, &AssignmentInstall{State: InstallBlocked, Reason: &held, At: later}, StoreRequestOnHold, patcherTitleHeld, true},
		"offer not yet required":     {storeRequestFacts{sameMac: true, offered: true}, &AssignmentInstall{State: InstallDeclarationAssigned, At: later}, StoreRequestQueued, "", true},
		"earlier failure, waiting":   {storeRequestFacts{sameMac: true, install: &bound, recent: true}, &AssignmentInstall{State: InstallFailed, At: earlier}, StoreRequestAwaitingConfirmation, "", true},
		"earlier failure, no answer": {storeRequestFacts{sameMac: true, install: &bound}, &AssignmentInstall{State: InstallFailed, At: earlier}, StoreRequestFailed, InstallFailed, false},
		"install retired":            {storeRequestFacts{sameMac: true, install: &bound, retired: true}, nil, StoreRequestFailed, storeFailureWithdrawn, false},
		"Mac enrolled again":         {storeRequestFacts{offered: true, install: &bound}, &AssignmentInstall{State: InstallManaged, At: later}, StoreRequestFailed, storeFailureReenrolled, false},
		"later request":              {storeRequestFacts{sameMac: true, closed: true, install: &bound}, &AssignmentInstall{State: InstallQueued, At: later}, StoreRequestFailed, storeFailureReplaced, false},
		"waiting for a licence":      {storeRequestFacts{sameMac: true, install: &bound}, &AssignmentInstall{State: InstallAwaitingLicence, At: later}, StoreRequestAwaitingLicence, "", true},
		"title held by the patcher":  {storeRequestFacts{sameMac: true, install: &bound}, &AssignmentInstall{State: InstallBlocked, Reason: &held, At: later}, StoreRequestOnHold, patcherTitleHeld, true},
		"reported but not recorded":  {storeRequestFacts{sameMac: true, install: &bound}, &AssignmentInstall{State: InstallManaged, At: later}, StoreRequestAwaitingConfirmation, "", true},
		"licence refused":            {storeRequestFacts{sameMac: true, install: &bound}, &AssignmentInstall{State: InstallLicenceFailed, At: later}, StoreRequestFailed, InstallLicenceFailed, false},
		"command lost":               {storeRequestFacts{sameMac: true, install: &bound}, &AssignmentInstall{State: InstallParked, At: later}, StoreRequestFailed, storeFailureLost, false},
		"confirmed, then erased":     {storeRequestFacts{closed: true, install: &bound, retired: true, confirmedAt: &later}, nil, StoreRequestConfirmed, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := test.facts
			got.RequestedAt = asked
			got.decide(test.install)
			reason := ""
			if got.Reason != nil {
				reason = *got.Reason
			}
			if got.State != test.state || reason != test.reason || got.inProgress() != test.busy || got.StateAt.Before(asked) {
				t.Fatalf("state %q reason %q in progress %v at %v", got.State, reason, got.inProgress(), got.StateAt)
			}
		})
	}
}
