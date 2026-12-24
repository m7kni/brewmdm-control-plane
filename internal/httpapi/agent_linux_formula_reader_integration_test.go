package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestAuthenticatedHTTPV11LinuxFormulaReader(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	const tag = deviceauthv2.ReaderCapabilityCandidateSchemaIDV11
	readers := deviceauthv2.LinuxFormulaReaderCapabilitiesV11()
	body := f.candidate(tag, readers)
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/challenges", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("Linux reader on a Mac: status %d, want 401", response.Code)
	}

	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE managed_endpoints SET platform='linux',
		homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, f.deviceID); err != nil {
		t.Fatal(err)
	}
	// The fixture submits a signed proof and checks the stored session on replay.
	f.session(t, "linux-formula", tag, readers)
}

func TestLinuxFormulaExecutorOnDeviceDetail(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	ctx := t.Context()
	service := ownerread.NewService(f.h.ApplicationPool(), 50, 1<<20)
	read := func(want string) {
		t.Helper()
		detail, err := service.Device(ctx, f.owner, f.deviceID)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(detail)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if got := string(fields["linuxFormulaExecutor"]); got != want {
			t.Errorf("device executor = %q, want %q", got, want)
		}
	}
	read("")
	if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, f.deviceID); err != nil {
		t.Fatal(err)
	}
	read("false")
	f.session(t, "formula-console", deviceauthv2.ReaderCapabilityCandidateSchemaIDV11, deviceauthv2.LinuxFormulaReaderCapabilitiesV11())
	read("true")
	if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE device_sessions SET status='revoked',revoked_at=now() WHERE device_id=$1`, f.deviceID); err != nil {
		t.Fatal(err)
	}
	read("false")
}

func TestLinuxFormulaBottleRefusal(t *testing.T) {
	t.Parallel()
	response := httptest.NewRecorder()
	writeOwnerOperationFailure(response, classifyOwnerOperationCommandError(command.ErrLinuxBottle))
	var result struct {
		Code      string `json:"error"`
		Cause     string `json:"cause"`
		Retryable *bool  `json:"retryable"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || response.Code != http.StatusConflict || result.Code != "missing-bottle" || result.Cause == "" || result.Retryable == nil || *result.Retryable {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
}
