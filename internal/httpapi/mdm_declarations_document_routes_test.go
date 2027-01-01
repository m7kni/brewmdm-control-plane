package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func TestMDMProductivityDocumentHTTPPersistedCurrentAndNativeOwner(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	admin := seedDeclarationsReader(ctx, t, h, 1, "admin")
	server := declarationsReadServer(t, h.ApplicationPool(), 100)
	service := declarative.NewOperatorService(h.ApplicationPool(), audit.NewPostgresAppender(), false)
	input := declarative.OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.screensharing.host.settings", Identifier: "com.example.persisted-http", Payload: []byte(`{"MaximumVirtualDisplays":1}`), EnrolmentIDs: []string{owner.enrolment.String()}}
	saved, err := service.Save(ctx, owner.session, input, "privacy-http-document-save-one")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if json.Unmarshal(saved.Body, &receipt) != nil || receipt.DeclarationID == "" {
		t.Fatal("save receipt")
	}
	get := func(identity mountedSyncIdentity, alter func(*http.Request)) (int, string) {
		return declarationsReadHTTP(t, server, identity, func(r *http.Request) {
			r.URL.Path = "/api/v1/mdm/declarations/" + receipt.DeclarationID + "/document"
			if alter != nil {
				alter(r)
			}
		})
	}
	code, body := get(owner, nil)
	var first declarative.ProductivityDocument
	if code != 200 || json.Unmarshal([]byte(body), &first) != nil {
		t.Fatalf("read code=%d body=%s", code, body)
	}
	input.DeclarationID = receipt.DeclarationID
	input.Payload = []byte(`{"MaximumVirtualDisplays":2}`)
	if _, err := service.Save(ctx, owner.session, input, "privacy-http-document-save-two"); err != nil {
		t.Fatal(err)
	}
	code, body = get(owner, nil)
	var second declarative.ProductivityDocument
	if code != 200 || json.Unmarshal([]byte(body), &second) != nil || second.RevisionID == first.RevisionID {
		t.Fatalf("current read code=%d body=%s", code, body)
	}
	var payload map[string]int
	if json.Unmarshal(second.Payload, &payload) != nil || payload["MaximumVirtualDisplays"] != 2 {
		t.Fatal("did not read persisted selected payload")
	}
	if code, document := get(admin, nil); code != 200 || document != body {
		t.Fatalf("admin did not read the current document: %d", code)
	}
	operator := seedDeclarationsReader(ctx, t, h, 2, "operator")
	if code, _ := get(operator, nil); code != 403 {
		t.Fatalf("operations-capable operator read=%d", code)
	}
	if code, _ := get(owner, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); code != 401 && code != 400 {
		t.Fatalf("missing CSRF=%d", code)
	}
	if code, _ := get(owner, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }); code != 400 {
		t.Fatalf("content type=%d", code)
	}
	if code, _ := get(owner, func(r *http.Request) { r.URL.RawQuery = "revision=old" }); code != 400 {
		t.Fatalf("query=%d", code)
	}
	_, collection := declarationsReadHTTP(t, server, admin, nil)
	if strings.Contains(collection, `"payload"`) {
		t.Fatal("broad collection exposed payload")
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_declaration_assignments SET cohort_workload_id=$1 WHERE declaration_id=$2`, uuid.New(), receipt.DeclarationID); err != nil {
		t.Fatal(err)
	}
	code, body = get(admin, nil)
	var refusal map[string]any
	if code != 404 || json.Unmarshal([]byte(body), &refusal) != nil || refusal["reason"] != "group-managed" || refusal["payload"] != nil {
		t.Fatalf("cohort edit refusal did not identify the applicable reason: HTTP %d", code)
	}
	code, body = get(operator, nil)
	if code != 403 || strings.Contains(body, "group-managed") {
		t.Fatalf("operator was authorised to see the edit-block reason: HTTP %d", code)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, owner.session.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(owner, nil); code != 403 {
		t.Fatalf("stale native owner=%d", code)
	}
}
