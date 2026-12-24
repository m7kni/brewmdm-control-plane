package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDenyServiceAnswersEveryRequestIdentically(t *testing.T) {
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "https://ordinary.example.test/mdm/v1/assets/a", nil),
		httptest.NewRequest(http.MethodGet, "https://ordinary.example.test/mdm/v1/profiles/11111111-1111-4111-8111-111111111111", nil),
		httptest.NewRequest(http.MethodHead, "https://ordinary.example.test/anything", nil),
		httptest.NewRequest(http.MethodPost, "https://ordinary.example.test/mdm/v1/assets/a", bytes.NewBufferString("body")),
	} {
		request.Header.Set("X-Forwarded-Tls-Client-Cert", "forged")
		response := httptest.NewRecorder()
		denyHandler{}.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || response.Body.Len() != 0 || response.Header().Get("Content-Length") != "0" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "" {
			t.Fatalf("response = status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.Bytes())
		}
	}
}

func TestDenyListenAddressRequiresHostAndPort(t *testing.T) {
	for _, value := range []string{"", "8082", ":8082", "localhost:8082", "0.0.0.0:0", "0.0.0.0:70000", "0.0.0.0:nope", "0.0.0.0:8082"} {
		_, err := listenAddress(value)
		if (err == nil) != (value == "0.0.0.0:8082") {
			t.Fatalf("listenAddress(%q) error=%v", value, err)
		}
	}
}
