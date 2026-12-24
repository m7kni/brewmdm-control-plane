package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type noticeSenderStub struct {
	actor       auth.Session
	target      devicemessage.Target
	input       devicemessage.SendInput
	key, device string
}

func (s *noticeSenderStub) Send(_ context.Context, actor auth.Session, target devicemessage.Target, input devicemessage.SendInput, key string) (devicemessage.SendResult, error) {
	s.actor, s.target, s.input, s.key = actor, target, input, key
	return devicemessage.SendResult{ID: uuid.NewString(), Recipients: 1}, nil
}

func (s *noticeSenderStub) ListForDevice(_ context.Context, actor auth.Session, device string) ([]devicemessage.DeviceMessageRecord, error) {
	s.actor, s.device = actor, device
	return nil, nil
}

func TestCompanionNoticeAuthoringAndReceipts(t *testing.T) {
	t.Parallel()
	sender := &noticeSenderStub{}
	actor := auth.Session{UserID: uuid.NewString(), ID: uuid.NewString(), Scope: auth.GeneralSession}
	router := chi.NewRouter()
	err := MountCompanionNoticeRoutes(router, CompanionNoticeRoutesConfig{
		PublicOrigin: ownerEnrollmentTestOrigin, AgentOrigin: "https://device.example.test",
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return actor, nil }),
		Sender:   sender, Agent: AgentNoticeRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: &agentNoticeFake{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	const key = "notice-fixture-key"
	id := uuid.NewString()
	request := func(method, origin, path, body string) *httptest.ResponseRecorder {
		req := ownerEnrollmentRequest(method, origin+path, body, bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
		if method == http.MethodPost {
			req.Header.Set("Idempotency-Key", key)
		} else {
			req.Header.Del("Content-Type")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	path := "/api/v1/device-messages/group/" + id
	const body = `{"title":"Maintenance","body":"Restart","deadlineText":"Tonight"}`
	if w := request(http.MethodPost, "https://device.example.test", path, body); w.Code != 404 || sender.key != "" {
		t.Fatalf("wrong host = %d", w.Code)
	}
	if w := request(http.MethodPost, ownerEnrollmentTestOrigin, path, `{"title":"Maintenance","body":"Restart","action":"run"}`); w.Code != 400 || sender.key != "" {
		t.Fatalf("unknown field = %d", w.Code)
	}
	if w := request(http.MethodPost, ownerEnrollmentTestOrigin, path, body); w.Code != 201 || sender.actor != actor || sender.key != key || sender.target != (devicemessage.Target{Kind: "group", ID: id}) || sender.input.Title != "Maintenance" || sender.input.Body != "Restart" || sender.input.DeadlineText == nil || *sender.input.DeadlineText != "Tonight" {
		t.Fatalf("send = %d, %+v", w.Code, sender)
	}
	sender.actor = auth.Session{}
	if w := request(http.MethodGet, ownerEnrollmentTestOrigin, "/api/v1/devices/"+id+"/messages", ""); w.Code != 200 || sender.device != id || sender.actor != actor || !bytes.Contains(w.Body.Bytes(), []byte(`"items":[]`)) {
		t.Fatalf("list = %d %s", w.Code, w.Body)
	}
}
