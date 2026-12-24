package adebridge

import (
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// refusal is errRefused tagged with the closed cause of the check that fired,
// so an operator can alert and chart on why a bridge operation refused without
// any request data. errors.Is against errRefused still matches and the public
// message is unchanged.
type refusal struct{ cause obs.Cause }

func (r refusal) Error() string          { return errRefused.Error() }
func (r refusal) Unwrap() error          { return errRefused }
func (r refusal) ClosedCause() obs.Cause { return r.cause }

// refused returns a bridge refusal carrying one closed cause. Every refusing
// site names its own cause; there is no untagged refusal.
func refused(cause obs.Cause) error {
	return refusal{cause: cause}
}

// machineInfoRefusal carries only the closed verifier cause, not its error
// chain. The shared bridge still reports bridge-recheck outside ADE enrolment.
type machineInfoRefusal struct {
	refusal
	machineInfoCause obs.Cause
}

func machineInfoRecheckRefused(err error) error {
	if cause, ok := machineinfo.RefusalCause(err); ok {
		return machineInfoRefusal{refusal{cause: obs.CauseADEEnrolBridgeRecheck}, cause}
	}
	return refused(obs.CauseADEEnrolBridgeRecheck)
}

// ADEEnrolMachineInfoCause returns the verifier cause carried by a bridge
// recheck refusal. Only ADE enrolment telemetry should use it.
func ADEEnrolMachineInfoCause(err error) (obs.Cause, bool) {
	var failure machineInfoRefusal
	if !errors.As(err, &failure) {
		return "", false
	}
	return failure.machineInfoCause, true
}

// RefusalCause names the closed cause of an ADE bridge refusal, or reports
// false for any other error. It carries no request data.
func RefusalCause(err error) (obs.Cause, bool) {
	return obs.CauseOf(err)
}

// assignmentCause names why the synced assignment readback was refused: the
// readback does not prove the assignment, or the database could not answer. A
// database fault is never reported as a verdict on the device.
func assignmentCause(err error) obs.Cause {
	if errors.Is(err, adesync.ErrBridgeAssignmentUnproven) {
		return obs.CauseADEEnrolBridgeAssignmentUnproven
	}
	return obs.CauseADEEnrolBridgeStateUnavailable
}

// writeRefusal is the refusal of a lifecycle write that failed. A write that
// already named its closed cause keeps it; any other fault is a state fault. A
// write fault is never reported as the reservation expiring.
func writeRefusal(err error) error {
	if cause, ok := RefusalCause(err); ok {
		return refused(cause)
	}
	return refused(obs.CauseADEEnrolBridgeStateUnavailable)
}
