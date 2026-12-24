package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

type NotificationService interface {
	Events(context.Context, auth.Session) ([]notification.Event, error)
	ListSinks(context.Context, auth.Session) ([]notification.SinkView, error)
	ListSubscriptions(context.Context, auth.Session) ([]notification.SubscriptionView, error)
	CreateSink(context.Context, auth.Session, notification.SinkInput) (notification.SinkView, error)
	UpdateSink(context.Context, auth.Session, string, notification.SinkInput) (notification.SinkView, error)
	DeleteSink(context.Context, auth.Session, string) error
	TestSink(context.Context, auth.Session, string) (notification.TestResult, error)
	ResumeSink(context.Context, auth.Session, string) (notification.SinkView, error)
	EventRecord(context.Context, auth.Session, string, string) (notification.EventRecordView, error)
	Subscribe(context.Context, auth.Session, notification.SubscriptionInput) (notification.SubscriptionView, error)
	SubscribeBatch(context.Context, auth.Session, notification.BatchSubscriptionInput) ([]notification.SubscriptionView, error)
	DeleteSubscription(context.Context, auth.Session, string) error
}

type NotificationRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        NotificationService
	ExpectedOrigin string
}

func MountNotificationRoutes(router chi.Router, config *NotificationRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("notification route dependencies are required")
	}
	routes := notificationRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service, origin: config.ExpectedOrigin}
	router.Method(http.MethodGet, "/api/v1/notifications/events", agentOperation{authz.NotificationsManage, routes.events})
	router.Method(http.MethodGet, "/api/v1/notifications/sinks", agentOperation{authz.NotificationsManage, routes.sinks})
	router.Method(http.MethodPost, "/api/v1/notifications/sinks", agentOperation{authz.NotificationsManage, routes.createSink})
	router.Method(http.MethodPut, "/api/v1/notifications/sinks/{sinkId}", agentOperation{authz.NotificationsManage, routes.updateSink})
	router.Method(http.MethodDelete, "/api/v1/notifications/sinks/{sinkId}", agentOperation{authz.NotificationsManage, routes.deleteSink})
	router.Method(http.MethodPost, "/api/v1/notifications/sinks/{sinkId}/test", agentOperation{authz.NotificationsManage, routes.testSink})
	router.Method(http.MethodPost, "/api/v1/notifications/sinks/{sinkId}/resume", agentOperation{authz.NotificationsManage, routes.resumeSink})
	router.Method(http.MethodGet, "/api/v1/notifications/event-records/{recordId}", agentOperation{authz.NotificationsManage, routes.eventRecord})
	router.Method(http.MethodGet, "/api/v1/notifications/subscriptions", agentOperation{authz.NotificationsManage, routes.subscriptions})
	router.Method(http.MethodPost, "/api/v1/notifications/subscriptions", agentOperation{authz.NotificationsManage, routes.subscribe})
	router.Method(http.MethodPost, "/api/v1/notifications/subscriptions/batch", agentOperation{authz.NotificationsManage, routes.subscribeBatch})
	router.Method(http.MethodDelete, "/api/v1/notifications/subscriptions/{subscriptionId}", agentOperation{authz.NotificationsManage, routes.deleteSubscription})
	return nil
}

type notificationRoutes struct {
	browser ownerEnrollmentRoutes
	service NotificationService
	origin  string
}

// eventRecord returns what one published event is about, so a webhook receiver
// that holds the notifications capability can read the record a delivery named.
func (routes notificationRoutes) eventRecord(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || !emptyBody(request) || headerPresent(request, "Content-Type") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.service.EventRecord(request.Context(), session, chi.URLParam(request, "recordId"), routes.origin)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

// resumeSink clears a paused sink so deliveries to it start again.
func (routes notificationRoutes) resumeSink(writer http.ResponseWriter, request *http.Request) {
	var input struct{}
	session, ok := routes.decodeStrict(writer, request, emptyObject, &input)
	if !ok {
		return
	}
	view, err := routes.service.ResumeSink(request.Context(), session, chi.URLParam(request, "sinkId"))
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes notificationRoutes) events(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || !emptyBody(request) || headerPresent(request, "Content-Type") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	items, err := routes.service.Events(request.Context(), session)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"items": items})
}

func (routes notificationRoutes) sinks(writer http.ResponseWriter, request *http.Request) {
	routes.list(writer, request, func(session auth.Session) (any, error) {
		return routes.service.ListSinks(request.Context(), session)
	})
}

func (routes notificationRoutes) subscriptions(writer http.ResponseWriter, request *http.Request) {
	routes.list(writer, request, func(session auth.Session) (any, error) {
		return routes.service.ListSubscriptions(request.Context(), session)
	})
}

func (routes notificationRoutes) list(writer http.ResponseWriter, request *http.Request, load func(auth.Session) (any, error)) {
	if request.URL.RawQuery != "" || !emptyBody(request) || headerPresent(request, "Content-Type") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	items, err := load(session)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"items": items})
}

var (
	notificationSinkSchema = strictObject{
		fields: map[string]strictRule{
			"kind":              {kind: strictString},
			"destinationSource": {kind: strictString},
			"host":              {kind: strictString},
			"url":               {kind: strictString},
			"signingKey":        {kind: strictString},
			"recipient":         {kind: strictString},
			"recipients":        {kind: strictStringArray},
		},
		required: required("kind", "destinationSource", "host", "url", "signingKey"),
	}
	notificationSubscribeSchema = strictObject{
		fields: map[string]strictRule{
			"sinkId":    {kind: strictString},
			"eventType": {kind: strictString},
			"groupIds":  {kind: strictStringArray},
		},
		required: required("sinkId", "eventType"),
	}
	notificationBatchSubscribeSchema = strictObject{
		fields: map[string]strictRule{
			"sinkId":     {kind: strictString},
			"eventTypes": {kind: strictStringArray},
			"groupIds":   {kind: strictStringArray},
		},
		required: required("sinkId", "eventTypes"),
	}
)

func (routes notificationRoutes) createSink(writer http.ResponseWriter, request *http.Request) {
	var input notification.SinkInput
	session, ok := routes.decodeStrict(writer, request, notificationSinkSchema, &input)
	if !ok {
		return
	}
	view, err := routes.service.CreateSink(request.Context(), session, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, view)
}

func (routes notificationRoutes) updateSink(writer http.ResponseWriter, request *http.Request) {
	var input notification.SinkInput
	session, ok := routes.decodeStrict(writer, request, notificationSinkSchema, &input)
	if !ok {
		return
	}
	view, err := routes.service.UpdateSink(request.Context(), session, chi.URLParam(request, "sinkId"), input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes notificationRoutes) deleteSink(writer http.ResponseWriter, request *http.Request) {
	routes.delete(writer, request, func(session auth.Session) error {
		return routes.service.DeleteSink(request.Context(), session, chi.URLParam(request, "sinkId"))
	})
}

func (routes notificationRoutes) deleteSubscription(writer http.ResponseWriter, request *http.Request) {
	routes.delete(writer, request, func(session auth.Session) error {
		return routes.service.DeleteSubscription(request.Context(), session, chi.URLParam(request, "subscriptionId"))
	})
}

func (routes notificationRoutes) delete(writer http.ResponseWriter, request *http.Request, remove func(auth.Session) error) {
	if request.URL.RawQuery != "" || !emptyBody(request) || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Origin", routes.browser.expectedOrigin) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := remove(session); err != nil {
		routes.failure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes notificationRoutes) testSink(writer http.ResponseWriter, request *http.Request) {
	var input struct{}
	session, ok := routes.decodeStrict(writer, request, emptyObject, &input)
	if !ok {
		return
	}
	result, err := routes.service.TestSink(request.Context(), session, chi.URLParam(request, "sinkId"))
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes notificationRoutes) subscribe(writer http.ResponseWriter, request *http.Request) {
	var input notification.SubscriptionInput
	session, ok := routes.decodeStrict(writer, request, notificationSubscribeSchema, &input)
	if !ok {
		return
	}
	view, err := routes.service.Subscribe(request.Context(), session, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, view)
}

func (routes notificationRoutes) subscribeBatch(writer http.ResponseWriter, request *http.Request) {
	var input notification.BatchSubscriptionInput
	session, ok := routes.decodeStrict(writer, request, notificationBatchSubscribeSchema, &input)
	if !ok {
		return
	}
	views, err := routes.service.SubscribeBatch(request.Context(), session, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{"items": views})
}

func (routes notificationRoutes) decode(writer http.ResponseWriter, request *http.Request, output any, keys ...string) (auth.Session, bool) {
	return routes.decodeBody(writer, request, func(raw []byte) bool { return decodeExact(raw, output, keys...) })
}

func (routes notificationRoutes) decodeStrict(writer http.ResponseWriter, request *http.Request, schema strictObject, output any) (auth.Session, bool) {
	return routes.decodeBody(writer, request, func(raw []byte) bool {
		_, err := decodeStrictObject(raw, schema)
		return err == nil && json.Unmarshal(raw, output) == nil
	})
}

func (routes notificationRoutes) decodeBody(writer http.ResponseWriter, request *http.Request, decode func([]byte) bool) (auth.Session, bool) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 64<<10+1))
	if err != nil || len(raw) > 64<<10 || !decode(raw) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(writer, request)
}

func (routes notificationRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, notification.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, notification.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	default:
		writeFailure(writer, FailureSet{Dependency: notification.ErrUnavailable})
	}
}
