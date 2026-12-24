package auditexport

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const (
	// timelineConcurrency bounds window reads per process on the shared pool.
	timelineConcurrency = 2
	// timelineReadBudget bounds one window read end to end, admission included.
	timelineReadBudget = 2 * time.Second
	// defaultTimelineAdmissionWait is how long a read queues for a slot before it is
	// refused as busy. Several console sessions can read at
	// once, so a third concurrent read is ordinary load: it waits briefly
	// instead of failing at once.
	defaultTimelineAdmissionWait = time.Second
)

// readBudgetContext is the production bound of one window read or export.
func readBudgetContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, timelineReadBudget)
}

var errTimelineBusy = errors.New("audit timeline admission stayed full")

// admitTimeline takes one of the bounded window-read slots, queueing for at
// most service.timelineAdmissionWait (and never past ctx).
func (service *Service) admitTimeline(ctx context.Context) (func(), error) {
	release := func() { <-service.timelineSlots }
	select {
	case service.timelineSlots <- struct{}{}:
		return release, nil
	default:
	}
	timer := time.NewTimer(service.timelineAdmissionWait)
	defer timer.Stop()
	select {
	case service.timelineSlots <- struct{}{}:
		return release, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, errTimelineBusy
	}
}

// artifactWriteTiming contains only monotonic elapsed times and the signed
// budget remaining on entry to the artifact insert. A non-positive remainder
// means the deadline was already reached before the call to pgx.
type artifactWriteTiming struct {
	admission, begin, read, prepareArtifact, writeArtifact, remainingBeforeArtifact time.Duration
}

// artifactWritePhases holds the clock samples from a windowed export up to the
// first artifact Exec. The Exec interval includes client and database work.
type artifactWritePhases struct {
	admissionStarted, admissionDone time.Time
	beginStarted, beginDone         time.Time
	readStarted, readDone           time.Time
	writeStarted                    time.Time
}

func (phases artifactWritePhases) attachDeadlineTiming(failure *unavailableError, deadline, writeDone time.Time) {
	if failure.cause != obs.ReadCauseDeadline {
		return
	}
	failure.writeTiming = &artifactWriteTiming{
		admission:               phases.admissionDone.Sub(phases.admissionStarted),
		begin:                   phases.beginDone.Sub(phases.beginStarted),
		read:                    phases.readDone.Sub(phases.readStarted),
		prepareArtifact:         phases.writeStarted.Sub(phases.readDone),
		writeArtifact:           writeDone.Sub(phases.writeStarted),
		remainingBeforeArtifact: deadline.Sub(phases.writeStarted),
	}
}

// unavailableError keeps a closed stage, cause, SQLSTATE and optional timing
// evidence. It never wraps the original error, whose text can carry SQL or row
// values; callers still match it with errors.Is(err, ErrUnavailable).
type unavailableError struct {
	stage       string
	cause       obs.ReadUnavailableCause
	sqlstate    string
	writeTiming *artifactWriteTiming // Internal only; not part of Error or telemetry.
}

func (err *unavailableError) Error() string {
	return fmt.Sprintf("%s: stage=%s cause=%s sqlstate=%s", ErrUnavailable, err.stage, err.cause, err.sqlstate)
}

func (err *unavailableError) Unwrap() error { return ErrUnavailable }

// describeUnavailable takes a fixed phase label from the call site, not error text.
func describeUnavailable(caller, bounded context.Context, stage string, cause error) *unavailableError {
	class, sqlstate := classifyUnavailable(caller, bounded, cause)
	return &unavailableError{stage: stage, cause: class, sqlstate: sqlstate}
}

// unavailable classifies a failed bounded read, records it, and returns the
// closed unavailable error. caller is the request's own context and bounded
// the read's derived one: a done caller means the client went away, a done
// bound with a live caller means the read's own budget ran out.
func (service *Service) unavailable(caller, bounded context.Context, surface obs.ReadSurface, stage obs.ReadStage, cause error) error {
	err := describeUnavailable(caller, bounded, string(stage), cause)
	obs.RecordReadUnavailable(caller, surface, stage, err.cause, err.sqlstate)
	return err
}

func classifyUnavailable(caller, bounded context.Context, err error) (obs.ReadUnavailableCause, string) {
	sqlstate := "none"
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) && closedSQLState(databaseError.Code) {
		sqlstate = databaseError.Code
	}
	switch {
	case errors.Is(err, errTimelineBusy):
		return obs.ReadCauseBusy, sqlstate
	case caller.Err() != nil:
		return obs.ReadCauseCancelled, sqlstate
	case bounded.Err() != nil || errors.Is(err, context.DeadlineExceeded) || pgconn.Timeout(err):
		return obs.ReadCauseDeadline, sqlstate
	case sqlstate == "57014":
		return obs.ReadCauseStatementTimeout, sqlstate
	case sqlstate == "40001" || sqlstate == "40P01":
		return obs.ReadCauseSerialization, sqlstate
	case len(sqlstate) == 5 && (sqlstate[:2] == "08" || sqlstate[:2] == "57" || sqlstate[:2] == "53"):
		return obs.ReadCauseConnection, sqlstate
	case databaseError != nil:
		return obs.ReadCauseDatabase, sqlstate
	case isConnectionFailure(err):
		return obs.ReadCauseConnection, sqlstate
	}
	return obs.ReadCauseOther, sqlstate
}

func isConnectionFailure(err error) bool {
	var connectError *pgconn.ConnectError
	return errors.As(err, &connectError) || pgconn.SafeToRetry(err)
}

func closedSQLState(code string) bool {
	if len(code) != 5 {
		return false
	}
	for _, character := range code {
		if (character < '0' || character > '9') && (character < 'A' || character > 'Z') {
			return false
		}
	}
	return true
}
