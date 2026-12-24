package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

type notificationServiceStub struct {
	NotificationService
	record  notification.EventRecordView
	err     error
	origin  string
	resumed string
}

func (stub *notificationServiceStub) EventRecord(_ context.Context, _ auth.Session, id, origin string) (notification.EventRecordView, error) {
	stub.origin = origin
	if stub.err != nil {
		return notification.EventRecordView{}, stub.err
	}
	view := stub.record
	view.ID = id
	return view, nil
}

func (stub *notificationServiceStub) ResumeSink(_ context.Context, _ auth.Session, id string) (notification.SinkView, error) {
	stub.resumed = id
	return notification.SinkView{ID: id, Kind: "teams"}, stub.err
}

func notificationRouter(t *testing.T, stub *notificationServiceStub) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	if err := MountNotificationRoutes(router, &NotificationRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Service: stub, ExpectedOrigin: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestNotificationEventRecordRouteReturnsTheRecordAndRefusesWithoutCapability(t *testing.T) {
	t.Parallel()
	const record = "123e4567-e89b-42d3-a456-426614174099"
	stub := &notificationServiceStub{record: notification.EventRecordView{EventType: notification.OperationCompleted, OccurredAt: time.Date(2026, 11, 29, 1, 0, 0, 0, time.UTC), Subject: &notification.Ref{Kind: "operation", ID: "123e4567-e89b-42d3-a456-426614174001"}}}
	router := notificationRouter(t, stub)
	get := func(path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	response := get("/api/v1/notifications/event-records/" + record)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || stub.origin != "https://control.example.test" {
		t.Fatalf("response = %d %v %s", response.Code, response.Header(), response.Body.String())
	}
	for _, want := range []string{`"id":"` + record + `"`, `"eventType":"operation.completed"`, `"kind":"operation"`, `"occurredAt":"2026-11-29T01:00:00Z"`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Fatalf("body lacks %s: %s", want, response.Body.String())
		}
	}
	if response = get("/api/v1/notifications/event-records/" + record + "?x=1"); response.Code != http.StatusBadRequest {
		t.Fatalf("query response = %d", response.Code)
	}
	stub.err = notification.ErrForbidden
	if response = get("/api/v1/notifications/event-records/" + record); response.Code != http.StatusForbidden {
		t.Fatalf("response without the capability = %d %s", response.Code, response.Body.String())
	}
	stub.err = notification.ErrInvalid
	if response = get("/api/v1/notifications/event-records/" + record); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown record response = %d", response.Code)
	}
}

func TestNotificationResumeRouteResumesAPausedSink(t *testing.T) {
	t.Parallel()
	stub := &notificationServiceStub{}
	router := notificationRouter(t, stub)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/notifications/sinks/123e4567-e89b-42d3-a456-426614174077/resume", strings.NewReader("{}"))
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://control.example.test")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || stub.resumed != "123e4567-e89b-42d3-a456-426614174077" {
		t.Fatalf("response = %d %s resumed=%q", response.Code, response.Body.String(), stub.resumed)
	}
}
