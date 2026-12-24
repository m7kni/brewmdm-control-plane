package applebusiness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// The four documents follow Apple's examples for
// https://developer.apple.com/documentation/applebusinessapi/create-an-orgdeviceactivity:
// the server only on the two assign types and unassignment, the deadline
// metadata only on the two deadline types.
func TestActivityRequestEncodesAppleDocuments(t *testing.T) {
	deadline := time.Date(2026, time.March, 15, 17, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		request ActivityRequest
		want    string
	}{
		{ActivityRequest{Type: ActivityAssignDevices, Server: "server-1", Devices: []OrgDeviceID{"device-a"}},
			`{"data":{"type":"orgDeviceActivities","attributes":{"activityType":"ASSIGN_DEVICES"},"relationships":{"mdmServer":{"data":{"type":"mdmServers","id":"server-1"}},"devices":{"data":[{"type":"orgDevices","id":"device-a"}]}}}}`},
		{ActivityRequest{Type: ActivityUnassignDevices, Server: "server-1", Devices: []OrgDeviceID{"device-a"}},
			`{"data":{"type":"orgDeviceActivities","attributes":{"activityType":"UNASSIGN_DEVICES"},"relationships":{"mdmServer":{"data":{"type":"mdmServers","id":"server-1"}},"devices":{"data":[{"type":"orgDevices","id":"device-a"}]}}}}`},
		{ActivityRequest{Type: ActivityAssignWithMigrationDeadline, Server: "server-1", Devices: []OrgDeviceID{"device-a", "device-b"}, Deadline: deadline},
			`{"data":{"type":"orgDeviceActivities","attributes":{"activityType":"ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE","activityTypeMetadata":{"mdmMigrationDeadlineDateTime":"2026-03-15T17:00:00.000Z"}},"relationships":{"mdmServer":{"data":{"type":"mdmServers","id":"server-1"}},"devices":{"data":[{"type":"orgDevices","id":"device-a"},{"type":"orgDevices","id":"device-b"}]}}}}`},
		{ActivityRequest{Type: ActivityUpdateMigrationDeadline, Devices: []OrgDeviceID{"device-a"}, Deadline: deadline},
			`{"data":{"type":"orgDeviceActivities","attributes":{"activityType":"UPDATE_MDM_MIGRATION_DEADLINE","activityTypeMetadata":{"mdmMigrationDeadlineDateTime":"2026-03-15T17:00:00.000Z"}},"relationships":{"devices":{"data":[{"type":"orgDevices","id":"device-a"}]}}}}`},
		{ActivityRequest{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"device-a"}},
			`{"data":{"type":"orgDeviceActivities","attributes":{"activityType":"CANCEL_MDM_MIGRATION"},"relationships":{"devices":{"data":[{"type":"orgDevices","id":"device-a"}]}}}}`},
	} {
		got, err := json.Marshal(tc.request)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s encoded %s (%v), want %s", tc.request.Type, got, err, tc.want)
		}
	}
	many := make([]OrgDeviceID, MaxActivityDevices()+1)
	for i := range many {
		many[i] = OrgDeviceID(fmt.Sprintf("device-%d", i))
	}
	for name, request := range map[string]ActivityRequest{
		"release is not offered":     {Type: "RELEASE_DEVICES", Devices: []OrgDeviceID{"device-a"}},
		"unassign without server":    {Type: ActivityUnassignDevices, Devices: []OrgDeviceID{"device-a"}},
		"assign without server":      {Type: ActivityAssignDevices, Devices: []OrgDeviceID{"device-a"}},
		"cancel with server":         {Type: ActivityCancelMigration, Server: "server-1", Devices: []OrgDeviceID{"device-a"}},
		"schedule without deadline":  {Type: ActivityAssignWithMigrationDeadline, Server: "server-1", Devices: []OrgDeviceID{"device-a"}},
		"assign with deadline":       {Type: ActivityAssignDevices, Server: "server-1", Devices: []OrgDeviceID{"device-a"}, Deadline: deadline},
		"no devices":                 {Type: ActivityCancelMigration},
		"duplicate device":           {Type: ActivityCancelMigration, Devices: []OrgDeviceID{"device-a", "device-a"}},
		"path segment device":        {Type: ActivityCancelMigration, Devices: []OrgDeviceID{"../device"}},
		"more than the device bound": {Type: ActivityCancelMigration, Devices: many},
	} {
		if _, err := json.Marshal(request); err == nil {
			t.Errorf("%s: encoded an invalid activity", name)
		}
	}
}

// Apple: the deadline "can't be more than 90 days in the future". The past is
// refused too, so an update can never force an immediate migration.
func TestCheckMigrationDeadlineEnforcesAppleDayBound(t *testing.T) {
	now := fixtureTime
	for _, tc := range []struct {
		name     string
		deadline time.Time
		want     error
	}{
		{"one second ahead", now.Add(time.Second), nil},
		{"exactly 90 days", now.Add(90 * 24 * time.Hour), nil},
		{"90 days and a second", now.Add(90*24*time.Hour + time.Second), ErrDeadlineOutOfBounds},
		{"now", now, ErrDeadlineOutOfBounds},
		{"past", now.Add(-time.Hour), ErrDeadlineOutOfBounds},
		{"zero", time.Time{}, ErrInvalidInput},
	} {
		if err := CheckMigrationDeadline(now, tc.deadline); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func activityFixture(t *testing.T, post http.HandlerFunc) (*Client, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	material, _ := fixtureMaterial(t, "a")
	var exchanges, posts atomic.Int32
	server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/oauth2/token":
			exchanges.Add(1)
			if r.ParseForm() != nil || r.PostForm.Get("scope") != "business.api" || r.PostForm.Get("client_assertion") == "" {
				t.Error("token exchange must post a client assertion for business.api")
			}
			replyJSON(w, validTokenJSON)
		case "/v1/orgDeviceActivities":
			posts.Add(1)
			if r.Method != http.MethodPost || r.Host != "api-business.apple.com" || r.Header.Get("Authorization") != "Bearer "+fixtureBearer || r.Header.Get("Content-Type") != "application/json" {
				t.Error("activity must be an authenticated JSON POST to the Apple origin")
			}
			post(w, r)
		default:
			t.Error("unexpected fixture endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := fixtureClient(t, server, "instance-a", "custody/a", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return material, nil
	})
	return c, &exchanges, &posts
}

func TestSubmitActivityExchangesTokenAndPostsOnce(t *testing.T) {
	deadline := fixtureTime.Add(30 * 24 * time.Hour)
	c, exchanges, posts := activityFixture(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var document struct {
			Data struct {
				Attributes struct {
					ActivityType string
					Metadata     struct{ MDMMigrationDeadlineDateTime string } `json:"activityTypeMetadata"`
				}
				Relationships struct {
					MDMServer struct{ Data struct{ ID string } }
				}
			}
		}
		if json.Unmarshal(body, &document) != nil || document.Data.Attributes.ActivityType != "ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE" ||
			document.Data.Attributes.Metadata.MDMMigrationDeadlineDateTime != "2026-01-31T12:00:00.000Z" || document.Data.Relationships.MDMServer.Data.ID != "server-1" {
			t.Errorf("unexpected activity document %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"type":"orgDeviceActivities","id":"f7e6d5c4-b3a2-1098-fedc-ba9876543210","attributes":{"status":"IN_PROGRESS","subStatus":"SUBMITTED","createdDateTime":"2026-01-01T12:00:00.000Z"}},"links":{"self":"https://api-business.apple.com/v1/orgDeviceActivities"}}`))
	})
	receipt, err := c.SubmitActivity(t.Context(), ActivityRequest{Type: ActivityAssignWithMigrationDeadline, Server: "server-1", Devices: []OrgDeviceID{"device-a"}, Deadline: deadline})
	if err != nil || receipt.ID != "f7e6d5c4-b3a2-1098-fedc-ba9876543210" || receipt.Status != "IN_PROGRESS" || receipt.SubStatus != "SUBMITTED" {
		t.Fatalf("receipt %+v err %v", receipt, err)
	}
	if exchanges.Load() != 1 || posts.Load() != 1 {
		t.Fatalf("exchanges=%d posts=%d, want one of each", exchanges.Load(), posts.Load())
	}
}

func TestSubmitActivityMapsAppleRefusals(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusConflict, ErrConflict},
		{http.StatusBadRequest, ErrRejected},
		{http.StatusUnprocessableEntity, ErrRejected},
		{http.StatusForbidden, ErrForbidden},
		{http.StatusTooManyRequests, ErrRateLimited},
		{http.StatusInternalServerError, ErrUpstream},
		// 200 is not Apple's success status for a created activity.
		{http.StatusOK, ErrUpstream},
	} {
		c, _, posts := activityFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) })
		_, err := c.SubmitActivity(t.Context(), ActivityRequest{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"device-a"}})
		if !errors.Is(err, tc.want) || posts.Load() != 1 {
			t.Errorf("status %d: %v after %d posts, want %v after one", tc.status, err, posts.Load(), tc.want)
		}
	}
	// A rejected bearer is never reused: the next submission exchanges again.
	c, exchanges, _ := activityFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	for range 2 {
		if _, err := c.SubmitActivity(t.Context(), ActivityRequest{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"device-a"}}); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("401: %v", err)
		}
	}
	if exchanges.Load() != 2 {
		t.Fatalf("exchanges=%d after two rejected bearers, want 2", exchanges.Load())
	}
}

func TestSubmitActivityRefusesOutOfBoundDeadlineBeforeAnyRequest(t *testing.T) {
	c, exchanges, posts := activityFixture(t, func(http.ResponseWriter, *http.Request) {})
	for _, deadline := range []time.Time{fixtureTime.Add(-time.Minute), fixtureTime.Add(91 * 24 * time.Hour)} {
		_, err := c.SubmitActivity(t.Context(), ActivityRequest{Type: ActivityUpdateMigrationDeadline, Devices: []OrgDeviceID{"device-a"}, Deadline: deadline})
		if !errors.Is(err, ErrDeadlineOutOfBounds) {
			t.Errorf("deadline %s: %v", deadline, err)
		}
	}
	if exchanges.Load() != 0 || posts.Load() != 0 {
		t.Fatalf("an out-of-bound deadline reached Apple: exchanges=%d posts=%d", exchanges.Load(), posts.Load())
	}
}

// Apple received the POST but the connection dropped before any response:
// the client must not resend it, and the caller sees an upstream failure it
// records as an unknown outcome.
func TestSubmitActivityIsNotReplayedAfterConnectionLoss(t *testing.T) {
	c, _, posts := activityFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not drop the fixture connection")
			return
		}
		_ = conn.Close()
	})
	_, err := c.SubmitActivity(t.Context(), ActivityRequest{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"device-a"}})
	if !errors.Is(err, ErrUpstream) || posts.Load() != 1 {
		t.Fatalf("dropped activity: %v after %d posts, want ErrUpstream after exactly one", err, posts.Load())
	}
	if outcome, cause := classifyActivity(err); outcome != ActivityUnknown || cause != "upstream" {
		t.Fatalf("a dropped activity is %s/%s, want unknown/upstream", outcome, cause)
	}
}
