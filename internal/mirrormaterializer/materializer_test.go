package mirrormaterializer

import (
	"net/http"
	"testing"
)

func TestEmptyQueueDocument(t *testing.T) {
	const routeReply = `{"error":"no-claimable-materialisation-job","cause":"The request conflicts with current state.","retryable":false,"requestId":"3f1f6d52-35a4-4a8e-9c52-0d9f8d6b1c11"}`
	json := func(value string) http.Header { return http.Header{"Content-Type": {value}} }
	cases := []struct {
		name   string
		header http.Header
		body   string
		want   bool
	}{
		{"real route reply", json("application/json"), routeReply + "\n", true},
		{"media type parameter", json("application/json; charset=utf-8"), routeReply, true},
		{"other conflict code", json("application/json"), `{"error":"mirror-materialisation-conflict","cause":"The request conflicts with current state.","retryable":false,"requestId":"x"}`, false},
		{"single key only", json("application/json"), `{"error":"no-claimable-materialisation-job"}`, false},
		{"unknown key", json("application/json"), `{"error":"no-claimable-materialisation-job","cause":"The request conflicts with current state.","retryable":false,"requestId":"x","extra":1}`, false},
		{"duplicate key then extra", json("application/json"), routeReply + `{}`, false},
		{"trailing data", json("application/json"), routeReply + " x", false},
		{"wrong cause", json("application/json"), `{"error":"no-claimable-materialisation-job","cause":"other","retryable":false,"requestId":"x"}`, false},
		{"retryable true", json("application/json"), `{"error":"no-claimable-materialisation-job","cause":"The request conflicts with current state.","retryable":true,"requestId":"x"}`, false},
		{"empty request id", json("application/json"), `{"error":"no-claimable-materialisation-job","cause":"The request conflicts with current state.","retryable":false,"requestId":""}`, false},
		{"wrong content type", json("text/plain"), routeReply, false},
		{"no content type", http.Header{}, routeReply, false},
		{"not json", json("application/json"), "no-claimable-materialisation-job", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := emptyQueueDocument(c.header, []byte(c.body)); got != c.want {
				t.Fatalf("emptyQueueDocument = %v, want %v", got, c.want)
			}
		})
	}
}
