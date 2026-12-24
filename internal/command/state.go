// Package command owns the authoritative server-side state machine for a
// bounded Wave 3 operation. Protocol byte framing intentionally remains in
// brewmdm-protocol; this package accepts only its already-canonical identities
// and digests.
package command

// TargetState is the persisted state of one immutable operation target.
type TargetState string

const (
	TargetQueued           TargetState = "queued"
	TargetOffered          TargetState = "offered"
	TargetAcknowledged     TargetState = "acknowledged"
	TargetRunning          TargetState = "running"
	TargetCancelled        TargetState = "cancelled"
	TargetExpired          TargetState = "expired"
	TargetSucceeded        TargetState = "succeeded"
	TargetFailed           TargetState = "failed"
	TargetAuthorityRevoked TargetState = "target-authority-revoked"
)

// validTargetTransition intentionally has no catch-all. In particular, it
// never permits expiry or cancellation after a process may have started.
func validTargetTransition(from, to TargetState) bool {
	switch from {
	case TargetQueued:
		return to == TargetOffered || to == TargetCancelled || to == TargetExpired || to == TargetFailed || to == TargetAuthorityRevoked
	case TargetOffered:
		return to == TargetQueued || to == TargetAcknowledged || to == TargetCancelled || to == TargetExpired || to == TargetFailed || to == TargetAuthorityRevoked
	case TargetAcknowledged:
		return to == TargetRunning || to == TargetQueued || to == TargetCancelled || to == TargetExpired || to == TargetFailed || to == TargetAuthorityRevoked
	case TargetRunning:
		return to == TargetSucceeded || to == TargetFailed || to == TargetAuthorityRevoked
	default:
		return false
	}
}

func terminalTargetState(state TargetState) bool {
	return state == TargetCancelled || state == TargetExpired || state == TargetSucceeded || state == TargetFailed || state == TargetAuthorityRevoked
}
