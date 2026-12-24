package enrol

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// adeReadbackFailure is an assignment refusal that also carries how old the
// serial's synced readback was and the observation bound. The evidence is
// numeric telemetry for the operator: it decides nothing, and the refusal it
// wraps keeps its step, cause, outward status and errors.Is matches.
type adeReadbackFailure struct {
	err      error
	readback obs.ADEEnrolReadback
}

func (f adeReadbackFailure) Error() string                          { return f.err.Error() }
func (f adeReadbackFailure) Unwrap() error                          { return f.err }
func (f adeReadbackFailure) ADEEnrolReadback() obs.ADEEnrolReadback { return f.readback }

// adeReadbackRefusal reports whether err is an assignment refusal that the
// readback age explains: the device is not assigned, or the readback does not
// prove its assignment.
func adeReadbackRefusal(err error) bool {
	refusal, named := obs.RefusalOf(err)
	return named && refusal.Surface == obs.SurfaceADEEnrol && (refusal.Cause == obs.CauseADEEnrolDeviceNotAssigned || refusal.Cause == obs.CauseADEEnrolBridgeAssignmentUnproven)
}

// adeReadbackEvidence reads the age, in whole seconds, of the latest synced
// readback for the serial on the server, and the configured observation bound.
// A serial that has no readback has no age. The serial is a query parameter
// only and never leaves this function.
func adeReadbackEvidence(ctx context.Context, pool *pgxpool.Pool, server, serial string) obs.ADEEnrolReadback {
	bound, err := adesync.AssignmentObservationAge()
	if err != nil {
		return obs.ADEEnrolReadback{}
	}
	readback := obs.ADEEnrolReadback{BoundSeconds: int64(bound.Seconds())}
	if pool == nil || server == "" || serial == "" {
		return readback
	}
	var age int64
	err = pool.QueryRow(ctx, `SELECT floor(extract(epoch FROM clock_timestamp()-r.sync_completed_at))::bigint
 FROM mdm_ade_bridge_readbacks b JOIN mdm_ade_sync_receipts r ON r.receipt_id=b.receipt_id
 WHERE b.server_id=$1 AND b.serial_number=$2`, server, serial).Scan(&age)
	// No readback row, or a failed read, leaves the age unknown: the bound alone
	// is still recorded.
	if err == nil && age >= 0 {
		readback.AgeSeconds, readback.HasAge = age, true
	}
	return readback
}

// withADEReadback attaches the readback age evidence to an assignment refusal
// and returns every other error, and nil, unchanged.
func withADEReadback(ctx context.Context, pool *pgxpool.Pool, server, serial string, err error) error {
	if err == nil || !adeReadbackRefusal(err) {
		return err
	}
	return adeReadbackFailure{err: err, readback: adeReadbackEvidence(ctx, pool, server, serial)}
}
