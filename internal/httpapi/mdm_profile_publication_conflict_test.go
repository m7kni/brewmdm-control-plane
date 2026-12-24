package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// Exercise only the response to a synthetic refusal, without a request,
// database, profile mutation, queue or device.
func TestPublishedProfileConflictResponse(t *testing.T) {
	t.Parallel()
	publication := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	for _, tt := range []struct {
		name  string
		write func(http.ResponseWriter, error)
		wrap  func(error) error
	}{
		{"profile removal", (mdmProfileRoutes{}).writeFailure, func(err error) error { return err }},
		{"layer revision", layerFailure, func(err error) error { return errors.Join(layercompose.ErrConflict, err) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, id := range []uuid.UUID{publication, uuid.Nil} {
				w := httptest.NewRecorder()
				tt.write(w, tt.wrap(&profiles.PublishedClaimConflict{PublicationID: id}))
				var body struct {
					Error     string `json:"error"`
					Cause     string `json:"cause"`
					Retryable *bool  `json:"retryable"`
					RequestID string `json:"requestId"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if w.Code != http.StatusConflict || w.Header().Get("Cache-Control") != "no-store" || body.Error != "invalid-state" || body.Retryable == nil || *body.Retryable || body.RequestID == "" {
					t.Fatalf("expected a non-retryable, non-cacheable conflict, got %d %s", w.Code, w.Body.String())
				}
				if !strings.Contains(body.Cause, "group publication") || !strings.Contains(body.Cause, "Make changes through that publication") {
					t.Fatalf("conflict did not direct the caller to the publication: %q", body.Cause)
				}
				if id != uuid.Nil && !strings.Contains(body.Cause, id.String()) {
					t.Fatalf("conflict did not identify the owning publication: %q", body.Cause)
				}
				if id == uuid.Nil && strings.Contains(body.Cause, uuid.Nil.String()) {
					t.Fatalf("conflict named an empty publication ID: %q", body.Cause)
				}
			}
		})
	}
}
