package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
)

func TestAppleBusinessActivitiesServedWithConfirmation(t *testing.T) {
	t.Parallel()
	const origin = "https://console.example.test"
	const fixtureID = "fixture-org-device"
	var lookedUp string
	var sent []applebusiness.ActivityInput
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "migration-test", Ready: mdmProfileOpenAPIReadiness{},
		AppleBusinessActivities: &AppleBusinessActivityRoutesConfig{
			Authorize: func(context.Context, auth.Session) error { return nil },
			Connected: func(context.Context) bool { return true },
			Sessions:  metadataSessionStub{}, ExpectedOrigin: origin, ResponseBytes: 4096,
			Lookup: func(_ context.Context, _ auth.Session, serial string) (applebusiness.OrgDeviceCandidate, error) {
				lookedUp = serial
				return applebusiness.OrgDeviceCandidate{ID: fixtureID, Destination: "fixture-destination", CanAssign: true, CanSchedule: true}, nil
			},
			Submit: func(_ context.Context, _ auth.Session, input applebusiness.ActivityInput) (applebusiness.ActivityRecord, error) {
				if input.ConfirmedServer != "fixture-destination" {
					return applebusiness.ActivityRecord{}, applebusiness.ErrActivityDestinationChanged
				}
				sent = append(sent, input)
				if input.Type == applebusiness.ActivityCancelMigration {
					return applebusiness.ActivityRecord{Outcome: applebusiness.ActivityUnknown}, applebusiness.ErrActivityUnavailable
				}
				return applebusiness.ActivityRecord{Outcome: applebusiness.ActivitySubmitted}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body, result string
		cookies            bool
		want               int
		sends              int
	}{
		{"status", `{"action":"status"}`, `"connected":true`, true, 200, 0},
		{"lookup", `{"action":"lookup","serialNumber":"SER-B"}`, `"destinationServerId":"fixture-destination","canAssign":true`, true, 200, 0},
		{"not confirmed", `{"action":"schedule","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","deadline":"2040-01-01T00:00:00Z"}`, "", true, 400, 0},
		{"not authenticated", `{"action":"cancel","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true}`, "", false, 401, 0},
		{"cancel with deadline", `{"action":"cancel","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true,"deadline":"2040-01-01T00:00:00Z"}`, "", true, 400, 0},
		{"assignment with deadline", `{"action":"assign","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true,"deadline":"2040-01-01T00:00:00Z"}`, "", true, 400, 0},
		{"release not offered", `{"action":"release","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true}`, "", true, 400, 0},
		{"missing destination", `{"action":"cancel","orgDeviceId":"fixture-org-device","confirmed":true}`, "", true, 400, 0},
		{"changed destination", `{"action":"cancel","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-old","confirmed":true}`, "", true, 409, 0},
		{"confirmed schedule", `{"action":"schedule","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true,"deadline":"2040-01-01T00:00:00Z"}`, `"outcome":"submitted"`, true, 202, 1},
		{"confirmed update", `{"action":"update","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true,"deadline":"2040-01-01T00:00:00Z"}`, `"outcome":"submitted"`, true, 202, 1},
		{"confirmed assignment", `{"action":"assign","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true}`, `"outcome":"submitted"`, true, 202, 1},
		{"confirmed unassignment", `{"action":"unassign","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true}`, `"outcome":"submitted"`, true, 202, 1},
		{"unassignment with deadline", `{"action":"unassign","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true,"deadline":"2040-01-01T00:00:00Z"}`, "", true, 400, 0},
		{"confirmed cancellation with unknown outcome", `{"action":"cancel","orgDeviceId":"fixture-org-device","destinationServerId":"fixture-destination","confirmed":true}`, `"outcome":"unknown"`, true, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/apple-business/device-activities", strings.NewReader(tc.body))
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Sec-Fetch-Mode", "cors")
			req.Header.Set("Content-Type", "application/json")
			if tc.cookies {
				metadataCookies(req)
			}
			before := len(sent)
			out := httptest.NewRecorder()
			router.ServeHTTP(out, req)
			if out.Code != tc.want || !strings.Contains(out.Body.String(), tc.result) {
				t.Fatalf("status %d, want %d with %s: %s", out.Code, tc.want, tc.result, out.Body)
			}
			if len(sent)-before != tc.sends {
				t.Fatal("unexpected activity submission")
			}
		})
	}
	if lookedUp != "SER-B" || len(sent) != 5 {
		t.Fatalf("lookup %q and activities %+v", lookedUp, sent)
	}
	for i, kind := range []applebusiness.ActivityType{
		applebusiness.ActivityAssignWithMigrationDeadline, applebusiness.ActivityUpdateMigrationDeadline, applebusiness.ActivityAssignDevices, applebusiness.ActivityUnassignDevices, applebusiness.ActivityCancelMigration,
	} {
		activity := sent[i]
		if activity.Type != kind || len(activity.Devices) != 1 || activity.Devices[0] != fixtureID ||
			(kind.NeedsDeadline() && activity.Deadline.Format(time.RFC3339) != "2040-01-01T00:00:00Z") ||
			(!kind.NeedsDeadline() && !activity.Deadline.IsZero()) {
			t.Fatalf("unexpected activity: %+v", activity)
		}
	}
}

type activityAuthority struct{ actor apitoken.Actor }

func (a activityAuthority) AdmitAgent(context.Context, string, string) (apitoken.Actor, error) {
	return a.actor, nil
}

func TestAppleBusinessAgentLookup(t *testing.T) {
	router := chi.NewRouter()
	actor := apitoken.Actor{TokenID: uuid.NewString(), UseID: uuid.New(), MintedByUserID: uuid.NewString(), Scope: apitoken.AgentOperations}
	if err := mountAppleBusinessActivityRoutes(router, AppleBusinessActivityRoutesConfig{
		Authorize: func(context.Context, auth.Session) error { return nil },
		Connected: func(context.Context) bool { return true },
		Sessions:  metadataSessionStub{}, ExpectedOrigin: "https://console.example.test", ResponseBytes: 4096,
		Lookup: func(_ context.Context, s auth.Session, serial string) (applebusiness.OrgDeviceCandidate, error) {
			if serial != "SER-B" || s.AgentGrant == nil || s.AgentGrant.UseID != actor.UseID || s.AgentGrant.Capability != applebusiness.ActivityCapability || s.UserID != actor.MintedByUserID {
				t.Fatal("wrong delegated lookup")
			}
			return applebusiness.OrgDeviceCandidate{ID: "dev-2"}, nil
		},
		Submit: func(context.Context, auth.Session, applebusiness.ActivityInput) (applebusiness.ActivityRecord, error) {
			t.Fatal("unexpected submission")
			return applebusiness.ActivityRecord{}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(contextWithAgentAuthority(t.Context(), activityAuthority{actor}), http.MethodPost, "/api/v1/mdm/apple-business/device-activities", strings.NewReader(`{"action":"lookup","serialNumber":"SER-B"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer fixture")
	out := httptest.NewRecorder()
	router.ServeHTTP(out, req)
	if out.Code != 200 || !strings.Contains(out.Body.String(), "dev-2") {
		t.Fatalf("delegated lookup = %d %s", out.Code, out.Body)
	}
}

func TestAppleBusinessConnectionRequiresCapability(t *testing.T) {
	const origin = "https://console.example.test"
	router := chi.NewRouter()
	allowed := false
	err := mountAppleBusinessActivityRoutes(router, AppleBusinessActivityRoutesConfig{
		Sessions: metadataSessionStub{}, ExpectedOrigin: origin, ResponseBytes: 4096,
		Authorize: func(context.Context, auth.Session) error {
			if !allowed {
				return applebusiness.ErrActivityForbidden
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body      string
		permitted bool
		want      int
	}{
		{`{"action":"lookup","serialNumber":"SER-B"}`, false, 403},
		{`{"action":"status"}`, false, 403},
		{`{"action":"lookup","serialNumber":"SER-B"}`, true, 503},
		{`{"action":"status"}`, true, 200},
	} {
		allowed = tc.permitted
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/apple-business/device-activities", strings.NewReader(tc.body))
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Content-Type", "application/json")
		metadataCookies(req)
		out := httptest.NewRecorder()
		router.ServeHTTP(out, req)
		if out.Code != tc.want || (out.Code == 200) != strings.Contains(out.Body.String(), `"connected":false`) {
			t.Fatalf("%+v: %d %s", tc, out.Code, out.Body)
		}
	}
}
