package httpapi

import (
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestLinkSuggestionQueryAllowsOneSelectorOnly(t *testing.T) {
	id := uuid.New()
	for _, raw := range []string{"deviceId=", "deviceId=not-an-id", "enrolmentId=" + uuid.Nil.String(), "cursor=", "cursor=AA", "cursor=%0A", "cursor=AA==", "cursor=_w", "cursor=YXBsZQ&deviceId=" + id.String(), "deviceId=" + id.String() + "&enrolmentId=" + id.String(), "cursor=QQ&cursor=QQ", "other=x", "deviceId=%zz"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.RawQuery = raw
		if _, ok := linkSuggestionQuery(r, 100); ok {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, key := range []string{"deviceId", "enrolmentId"} {
		r := httptest.NewRequest("GET", "/?"+key+"="+id.String(), nil)
		q, ok := linkSuggestionQuery(r, 100)
		if !ok || key == "deviceId" && q.DeviceID != id || key == "enrolmentId" && q.EnrolmentID != id {
			t.Errorf("failed to parse %s", key)
		}
	}
	r := httptest.NewRequest("GET", "/?cursor=YXBsZQ", nil)
	if _, ok := linkSuggestionQuery(r, 5); ok {
		t.Fatal("accepted oversized cursor")
	}
	if q, ok := linkSuggestionQuery(r, 6); !ok || q.After != "aple" {
		t.Fatal("failed to decode cursor")
	}
}
