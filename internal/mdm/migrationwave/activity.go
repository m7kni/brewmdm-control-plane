package migrationwave

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ActivityCapability and ActivityReadCapability are the two authorities a
// request to Apple for a wave needs: the one a single device's request takes,
// and the one that reads device lists.
const (
	ActivityCapability     = applebusiness.ActivityCapability
	ActivityReadCapability = authz.DeviceGroupsRead
)

// ActivityType is what a wave asks Apple to do with its devices.
type ActivityType string

// The activity types.
const (
	ActivitySchedule       ActivityType = "schedule"
	ActivityChangeDeadline ActivityType = "change-deadline"
	ActivityCancel         ActivityType = "cancel"
)

// ActivityTypes lists the closed vocabulary for the API description.
func ActivityTypes() []ActivityType {
	return []ActivityType{ActivitySchedule, ActivityChangeDeadline, ActivityCancel}
}

// apple returns Apple's name for the activity, or "" for an unknown type.
func (t ActivityType) apple() applebusiness.ActivityType {
	switch t {
	case ActivitySchedule:
		return applebusiness.ActivityAssignWithMigrationDeadline
	case ActivityChangeDeadline:
		return applebusiness.ActivityUpdateMigrationDeadline
	case ActivityCancel:
		return applebusiness.ActivityCancelMigration
	default:
		return ""
	}
}

// ActivityRequest asks Apple to act on one batch of a wave's devices.
// ConfirmedServer is the service the administrator was shown, and Deadline is
// set for every type but a cancellation.
type ActivityRequest struct {
	Type             ActivityType
	Deadline         *time.Time
	ConfirmedServer  string
	ExpectedRevision int64
}

// Activity is one recorded request to Apple. ResolvedAt is nil when its
// outcome could not be written, which leaves the outcome unknown.
type Activity struct {
	ID          string                        `json:"id"`
	Type        ActivityType                  `json:"type"`
	Outcome     applebusiness.ActivityOutcome `json:"outcome"`
	Cause       *string                       `json:"cause"`
	Deadline    *time.Time                    `json:"deadline"`
	RequestedAt time.Time                     `json:"requestedAt"`
	ResolvedAt  *time.Time                    `json:"resolvedAt"`
}

// SkippedCount is how many devices of the wave were left out for one reason.
type SkippedCount struct {
	Reason ScheduleObstacle `json:"reason"`
	Count  int              `json:"count"`
}

// ActivityResult says what one request did. Activity is nil when no device
// could be named. SubmittedDevices are the devices the activity named, whatever
// its outcome, and RemainingDevices those another request would name next.
type ActivityResult struct {
	Activity         *Activity      `json:"activity"`
	SubmittedDevices int            `json:"submittedDevices"`
	RemainingDevices int            `json:"remainingDevices"`
	Skipped          []SkippedCount `json:"skipped"`
}

// errNothingToRequest ends a request that no device of the wave is ready for.
var errNothingToRequest = errors.New("no device of the migration wave is ready for the request")

// SubmitActivity asks Apple to schedule, reschedule or cancel the migration of
// the next devices of an open wave, as many as one Apple activity takes. The
// wave stays locked from choosing the devices until the pending activity that
// names them is committed, so two requests cannot name the same device. The
// one call to Apple follows, and nothing is ever sent again by itself.
func (s *Service) SubmitActivity(ctx context.Context, session auth.Session, wave string, request ActivityRequest) (ActivityResult, error) {
	activity := request.Type.apple()
	if !s.valid() || ctx == nil || activity == "" || request.ExpectedRevision < 1 || activity.NeedsDeadline() == (request.Deadline == nil) {
		return ActivityResult{}, ErrInvalid
	}
	id, err := parseID(wave)
	if err != nil {
		return ActivityResult{}, err
	}
	// Only a caller who may use the connection learns whether there is one.
	if err := applebusiness.AuthorizeActivities(ctx, s.pool, session); errors.Is(err, applebusiness.ErrActivityForbidden) {
		return ActivityResult{}, ErrForbidden
	} else if err != nil {
		return ActivityResult{}, known(err)
	}
	if s.apple.Activities == nil || !s.apple.connected(ctx) {
		return ActivityResult{}, ErrNotConnected
	}
	input := applebusiness.ActivityInput{Type: activity, ConfirmedServer: applebusiness.MDMServerID(request.ConfirmedServer)}
	if request.Deadline != nil {
		// Apple is sent whole seconds.
		at := request.Deadline.UTC().Truncate(time.Second)
		request.Deadline, input.Deadline = &at, at
	}
	var result ActivityResult
	chosen := false
	record, err := s.apple.Activities.SubmitWave(ctx, session, input, id, func(ctx context.Context, tx pgx.Tx, now time.Time) ([]applebusiness.OrgDeviceID, error) {
		devices, err := s.chooseDevices(ctx, tx, session, id, request, moment{now: now, connected: true}, &result)
		if errors.Is(err, errNothingToRequest) {
			return nil, store.ExpectedRollback(err)
		}
		chosen = err == nil
		return devices, refused(err)
	})
	switch {
	case errors.Is(err, errNothingToRequest):
		return result, nil
	case err != nil && record.Outcome == applebusiness.ActivityUnknown:
		// Apple was called and only the outcome's record failed.
	case errors.Is(err, applebusiness.ErrActivityForbidden) && !chosen:
		return ActivityResult{}, ErrForbidden
	case errors.Is(err, applebusiness.ErrActivityInvalid):
		return ActivityResult{}, ErrInvalid
	case errors.Is(err, applebusiness.ErrDeadlineOutOfBounds):
		return ActivityResult{}, ErrDeadline
	case errors.Is(err, applebusiness.ErrActivityDestinationChanged):
		return ActivityResult{}, ErrDestinationChanged
	case err != nil:
		return ActivityResult{}, known(err)
	}
	result.Activity = &Activity{ID: record.ID.String(), Type: request.Type, Outcome: record.Outcome, Deadline: request.Deadline, RequestedAt: record.RequestedAt}
	if record.Cause != "" {
		result.Activity.Cause = &record.Cause
	}
	if !record.ResolvedAt.IsZero() {
		result.Activity.ResolvedAt = &record.ResolvedAt
	}
	return result, nil
}

// chooseDevices locks the wave and picks its next devices in serial number
// order, filling in everything of the result but the activity.
func (s *Service) chooseDevices(ctx context.Context, tx pgx.Tx, session auth.Session, wave uuid.UUID, request ActivityRequest, at moment, result *ActivityResult) ([]applebusiness.OrgDeviceID, error) {
	if err := auth.RequireActorSecondaryRead(ctx, tx, session, at.now, ActivityCapability, ActivityReadCapability, true); errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, ErrForbidden
	} else if err != nil {
		return nil, err
	}
	current, err := lockOpenWave(ctx, tx, wave)
	if err != nil {
		return nil, err
	}
	if current.Revision != request.ExpectedRevision {
		return nil, ErrChanged
	}
	if request.Deadline != nil && request.Deadline.Before(at.now.Add(time.Duration(s.limits.ScheduleMinimumLeadHours)*time.Hour)) {
		return nil, ErrDeadline
	}
	shot, err := s.snapshot(ctx, tx, []uuid.UUID{wave}, at)
	if err != nil {
		return nil, err
	}
	obstacle := manageObstacle
	if request.Type == ActivitySchedule {
		obstacle = scheduleObstacle
		readiness, err := s.readiness(ctx, tx, shot)
		if err != nil {
			return nil, err
		}
		for _, item := range readiness.Items {
			if item.Status == StatusBlocker {
				return nil, ErrNotReady
			}
		}
	}
	skipped := map[ScheduleObstacle]int{}
	var ready []applebusiness.OrgDeviceID
	for _, device := range shot.devices {
		reason, _ := derive(device.facts, shot.source)
		if StateOf(reason) == StateMoved {
			skipped[ObstacleAlreadyMoved]++
		} else if found := obstacle(device.facts, shot.source); found != "" {
			skipped[found]++
		} else {
			ready = append(ready, applebusiness.OrgDeviceID(device.facts.apple().id))
		}
	}
	admitted, err := s.apple.Activities.Admitted(ctx, tx, request.Type.apple(), ready)
	if err != nil {
		return nil, err
	}
	devices := make([]applebusiness.OrgDeviceID, 0, applebusiness.MaxActivityDevices())
	for _, id := range ready {
		switch {
		case !admitted[id]:
			// The sync moved on, or its reads disagree: wait for the next one.
			skipped[ObstacleAppleStateUnknown]++
		case len(devices) < applebusiness.MaxActivityDevices():
			devices = append(devices, id)
		default:
			result.RemainingDevices++
		}
	}
	result.SubmittedDevices, result.Skipped = len(devices), []SkippedCount{}
	for _, reason := range ScheduleObstacles() {
		if skipped[reason] != 0 {
			result.Skipped = append(result.Skipped, SkippedCount{Reason: reason, Count: skipped[reason]})
		}
	}
	if len(devices) == 0 {
		return nil, errNothingToRequest
	}
	return devices, nil
}
