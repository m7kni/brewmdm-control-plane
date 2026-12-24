package applebusiness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

const orgDeviceActivitiesPath = "/v1/orgDeviceActivities"

// ActivityType is one organisation device activity this client may submit.
// Release is deliberately absent: it removes devices from the organisation,
// which this integration never offers.
type ActivityType string

// The activity types Apple documents for assignment and migration.
const (
	ActivityAssignDevices               ActivityType = "ASSIGN_DEVICES"
	ActivityUnassignDevices             ActivityType = "UNASSIGN_DEVICES"
	ActivityAssignWithMigrationDeadline ActivityType = "ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE"
	ActivityUpdateMigrationDeadline     ActivityType = "UPDATE_MDM_MIGRATION_DEADLINE"
	ActivityCancelMigration             ActivityType = "CANCEL_MDM_MIGRATION"
)

// Valid reports whether t is one of the five supported activity types.
func (t ActivityType) Valid() bool {
	switch t {
	case ActivityAssignDevices, ActivityUnassignDevices, ActivityAssignWithMigrationDeadline, ActivityUpdateMigrationDeadline, ActivityCancelMigration:
		return true
	}
	return false
}

// NeedsServer reports whether the request names the mdmServer relationship:
// the service devices are assigned to, or for unassignment the service they
// leave.
func (t ActivityType) NeedsServer() bool {
	return t == ActivityAssignDevices || t == ActivityUnassignDevices || t == ActivityAssignWithMigrationDeadline
}

// NeedsDeadline reports whether the activity carries a migration deadline.
func (t ActivityType) NeedsDeadline() bool {
	return t == ActivityAssignWithMigrationDeadline || t == ActivityUpdateMigrationDeadline
}

// MaxActivityDevices bounds the devices one activity names.
func MaxActivityDevices() int { return limits.ActivityMaxDevices }

// CheckMigrationDeadline enforces Apple's day bound before any call: the
// deadline must be after now and no more than 90 days after it. Apple lets an
// update move a deadline into the past, which makes the device migrate at
// once without a deferral; this integration refuses that, so an operator can
// never force an immediate migration by mistake.
func CheckMigrationDeadline(now, deadline time.Time) error {
	if now.IsZero() || deadline.IsZero() {
		return ErrInvalidInput
	}
	latest := now.Add(time.Duration(limits.MigrationDeadlineMaxDays) * 24 * time.Hour)
	if !deadline.After(now) || deadline.After(latest) {
		return ErrDeadlineOutOfBounds
	}
	return nil
}

// ActivityRequest names Apple resource IDs. The client checks shape and the
// day bound; it cannot prove the devices belong to this organisation or that
// the server is this instance's own. The activity service proves both first.
type ActivityRequest struct {
	Type     ActivityType
	Server   MDMServerID
	Devices  []OrgDeviceID
	Deadline time.Time
}

// ActivityID is Apple's organisation device activity resource ID.
type ActivityID string

// ActivityReceipt is Apple's acceptance of a submitted activity. Acceptance is
// not completion: Apple processes the activity asynchronously.
type ActivityReceipt struct {
	ID        ActivityID
	Status    string
	SubStatus string
}

func (r ActivityRequest) validate() error {
	if !r.Type.Valid() || len(r.Devices) == 0 || len(r.Devices) > limits.ActivityMaxDevices {
		return ErrInvalidInput
	}
	if r.Type.NeedsServer() != (r.Server != "") || (r.Server != "" && !safeSegment(string(r.Server))) {
		return ErrInvalidInput
	}
	if r.Type.NeedsDeadline() == r.Deadline.IsZero() {
		return ErrInvalidInput
	}
	seen := make(map[OrgDeviceID]struct{}, len(r.Devices))
	for _, id := range r.Devices {
		if _, duplicate := seen[id]; duplicate || !safeSegment(string(id)) {
			return ErrInvalidInput
		}
		seen[id] = struct{}{}
	}
	return nil
}

// MarshalJSON builds Apple's OrgDeviceActivityCreateRequest document.
func (r ActivityRequest) MarshalJSON() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	type linkage struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	type metadata struct {
		Deadline string `json:"mdmMigrationDeadlineDateTime"`
	}
	type server struct {
		Data linkage `json:"data"`
	}
	var request struct {
		Data struct {
			Type       string `json:"type"`
			Attributes struct {
				ActivityType string    `json:"activityType"`
				Metadata     *metadata `json:"activityTypeMetadata,omitempty"`
			} `json:"attributes"`
			Relationships struct {
				MDMServer *server `json:"mdmServer,omitempty"`
				Devices   struct {
					Data []linkage `json:"data"`
				} `json:"devices"`
			} `json:"relationships"`
		} `json:"data"`
	}
	request.Data.Type = "orgDeviceActivities"
	request.Data.Attributes.ActivityType = string(r.Type)
	if r.Type.NeedsDeadline() {
		request.Data.Attributes.Metadata = &metadata{Deadline: r.Deadline.UTC().Format("2006-01-02T15:04:05.000Z07:00")}
	}
	if r.Type.NeedsServer() {
		request.Data.Relationships.MDMServer = &server{Data: linkage{Type: "mdmServers", ID: string(r.Server)}}
	}
	request.Data.Relationships.Devices.Data = make([]linkage, 0, len(r.Devices))
	for _, id := range r.Devices {
		request.Data.Relationships.Devices.Data = append(request.Data.Relationships.Devices.Data, linkage{Type: "orgDevices", ID: string(id)})
	}
	return json.Marshal(request)
}

// SubmitActivity posts one activity exactly once. The transport never replays
// it: the body cannot be rewound and every request uses a fresh connection.
// A transport failure after sending returns ErrUpstream, which the caller
// must treat as an unknown outcome, never as a refusal to retry.
func (c *Client) SubmitActivity(ctx context.Context, request ActivityRequest) (ActivityReceipt, error) {
	return c.submitActivity(ctx, request, "")
}

func (c *Client) submitActivity(ctx context.Context, request ActivityRequest, requiredVersion string) (ActivityReceipt, error) {
	if ctx == nil {
		return ActivityReceipt{}, ErrInvalidInput
	}
	if err := request.validate(); err != nil {
		return ActivityReceipt{}, err
	}
	if request.Type.NeedsDeadline() {
		if err := CheckMigrationDeadline(c.now(), request.Deadline); err != nil {
			return ActivityReceipt{}, err
		}
	}
	body, err := json.Marshal(request)
	if err != nil {
		return ActivityReceipt{}, ErrInvalidInput
	}
	token, err := c.token(ctx, requiredVersion)
	if err != nil {
		return ActivityReceipt{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, businessOrigin+orgDeviceActivitiesPath, bytes.NewReader(body))
	if err != nil {
		return ActivityReceipt{}, ErrInvalidInput
	}
	// Without GetBody the transport cannot resend the activity on its own.
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+token.value)
	req.Header.Set("Content-Type", "application/json")
	var response struct {
		Data struct {
			Type       string
			ID         ActivityID
			Attributes struct {
				Status    string
				SubStatus string
			}
		}
	}
	if err := c.requestJSONStatus(req, http.StatusCreated, limits.ActivityResponseBytes, &response); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			token.rejected.Store(true)
		}
		return ActivityReceipt{}, err
	}
	d := response.Data
	if d.Type != "orgDeviceActivities" || !safeSegment(string(d.ID)) || !validActivityStatus(d.Attributes.Status) || len(d.Attributes.SubStatus) > 64 {
		// Apple answered 201, so the activity may exist: report the response
		// as invalid and let the caller record an unknown outcome.
		return ActivityReceipt{}, ErrInvalidResponse
	}
	return ActivityReceipt{ID: d.ID, Status: d.Attributes.Status, SubStatus: d.Attributes.SubStatus}, nil
}

func validActivityStatus(status string) bool {
	switch status {
	case "COMPLETED", "IN_PROGRESS", "STOPPED", "FAILED":
		return true
	}
	return false
}
