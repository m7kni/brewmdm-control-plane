package report

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestReadScheduleMutationInputIsBoundedAndClosed(t *testing.T) {
	valid := `{"types":["software-inventory"],"windowSeconds":1,"cadenceSeconds":1,"recipientEmailIdentityIds":["11111111-1111-4111-8111-111111111111"]}`
	validAttachCSV := `{"types":["software-inventory"],"windowSeconds":1,"cadenceSeconds":1,"attachCsv":true,"recipientEmailIdentityIds":["11111111-1111-4111-8111-111111111111"]}`
	invalidAttachCSV := `{"types":["software-inventory"],"windowSeconds":1,"cadenceSeconds":1,"attachCsv":"yes","recipientEmailIdentityIds":["11111111-1111-4111-8111-111111111111"]}`
	tests := []struct {
		name      string
		action    scheduleMutationAction
		body      []byte
		ok        bool
		attachCSV bool
	}{
		{name: "create accepts one closed object", action: scheduleMutationCreate, body: []byte(valid), ok: true},
		{name: "create accepts attachCsv boolean", action: scheduleMutationCreate, body: []byte(validAttachCSV), ok: true, attachCSV: true},
		{name: "create rejects non-boolean attachCsv", action: scheduleMutationCreate, body: []byte(invalidAttachCSV)},
		{name: "create rejects trailing JSON", action: scheduleMutationCreate, body: []byte(valid + `{}`)},
		{name: "create rejects bound plus one", action: scheduleMutationCreate, body: bytes.Repeat([]byte("x"), int(browserauth.BrowserAuthOuterIngressBytes)+1)},
		{name: "delete accepts empty body", action: scheduleMutationDelete, body: nil, ok: true},
		{name: "delete rejects a body", action: scheduleMutationDelete, body: []byte(`{}`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			in, ok := readScheduleMutationInput(bytes.NewReader(test.body), test.action)
			if ok != test.ok || in.AttachCSV != test.attachCSV {
				t.Fatalf("readScheduleMutationInput() = (%+v, %t), want (attachCSV=%t, %t)", in, ok, test.attachCSV, test.ok)
			}
		})
	}
}

func TestReportWritersRefuseCaching(t *testing.T) {
	jsonResponse := httptest.NewRecorder()
	writeReportJSON(jsonResponse, http.StatusOK, map[string]string{"status": "ok"})
	if got := jsonResponse.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("JSON Cache-Control = %q", got)
	}

	csvResponse := httptest.NewRecorder()
	writeReportBytes(csvResponse, http.StatusOK, "text/csv", []byte("column\nvalue\n"))
	if got := csvResponse.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("CSV Cache-Control = %q", got)
	}

	emptyResponse := httptest.NewRecorder()
	writeReportNoContent(emptyResponse)
	if got := emptyResponse.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("no-content Cache-Control = %q", got)
	}
	if emptyResponse.Code != http.StatusNoContent || strings.TrimSpace(emptyResponse.Body.String()) != "" {
		t.Fatalf("no-content response = %d %q", emptyResponse.Code, emptyResponse.Body.String())
	}
}
