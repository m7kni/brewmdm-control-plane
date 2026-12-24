package machineinfo

import (
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// causedRefusal is a MachineInfo refusal tagged with the closed verifier stage
// that refused. errors.Is still matches the original sentinel and the public
// message is unchanged, so a caller's response never depends on the cause. The
// cause is vocabulary only: no document byte, certificate or identifier.
type causedRefusal struct {
	err   error
	cause obs.Cause
}

func (c causedRefusal) Error() string          { return c.err.Error() }
func (c causedRefusal) Unwrap() error          { return c.err }
func (c causedRefusal) ClosedCause() obs.Cause { return c.cause }

// refusedAs tags err with cause, keeping a more specific cause already set by
// an inner site (for example a budget inside the CMS stage).
func refusedAs(cause obs.Cause, err error) error {
	if err == nil {
		return nil
	}
	var existing causedRefusal
	if errors.As(err, &existing) {
		return err
	}
	// An unavailable verifier is a server-side condition at any stage, never
	// a verdict on the document.
	if errors.Is(err, ErrUnavailable) {
		cause = obs.CauseADEEnrolMachineInfoUnavailable
	}
	return causedRefusal{err: err, cause: cause}
}

// errBudget is a local parser budget refusal (size, depth, element or count).
func errBudget() error {
	return causedRefusal{err: ErrUnsupported, cause: obs.CauseADEEnrolMachineInfoBudget}
}

// RefusalCause names the closed verifier stage behind a refusal returned by
// Verify or Recheck, or reports false for any other error. It carries no
// request data.
func RefusalCause(err error) (obs.Cause, bool) {
	return obs.CauseOf(err)
}
