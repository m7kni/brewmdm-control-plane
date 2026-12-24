package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func assertPublicFailure(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("response status = %d, want %d; body=%s", response.Code, status, response.Body.String())
	}
	var payload struct {
		Error     string `json:"error"`
		Cause     string `json:"cause"`
		Retryable *bool  `json:"retryable"`
		RequestID string `json:"requestId"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode failure body: %v; body=%s", err, response.Body.String())
	}
	expectedCause, expectedRetryable := inferFailureMetadata(status, code)
	if payload.Error != code || payload.Cause != expectedCause || payload.Retryable == nil || *payload.Retryable != expectedRetryable || payload.RequestID == "" || response.Header().Get("X-Request-ID") != payload.RequestID {
		t.Fatalf("failure payload=%#v headers=%v, want code=%q and public metadata", payload, response.Header(), code)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control=%q, want no-store", response.Header().Get("Cache-Control"))
	}
}
