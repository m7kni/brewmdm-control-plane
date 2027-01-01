package declarative

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

const reopenedPropertiesType = "com.apple.management.properties"

// A package and management properties reopen as the persisted current revision,
// so a stored one is corrected in the console.
func TestDocumentReopensPackageAndManagementProperties(t *testing.T) {
	t.Parallel()
	f, s := payloadFixture(t)
	ctx := context.Background()
	for _, row := range []struct{ class, kind, identifier, first, second string }{
		{"configuration", packageType, "com.example.reopened-package", validPackage, `{"ManifestURL":"https://example.test/second.plist","UninstallBehavior":{"Remove":true}}`},
		{"management", reopenedPropertiesType, "com.example.reopened-properties", `{"is-part-time":false,"groups":["teacher",{"grade":1}]}`, `{"is-part-time":true}`},
	} {
		t.Run(row.kind, func(t *testing.T) {
			request := OperatorSaveRequest{DeclarationClass: row.class, DeclarationType: row.kind, Identifier: row.identifier, Payload: []byte(row.first), EnrolmentIDs: []string{f.enrolmentA.String()}}
			result, err := s.Save(ctx, f.session, request, "open-document-first-"+row.class)
			id := savedID(t, result, err)
			first, err := s.ReadProductivityDocument(ctx, f.session, id)
			if err != nil || first.Type != row.kind || first.Identifier != row.identifier || !sameDocumentPayload(first.Payload, row.first) {
				t.Fatalf("reopen = %+v, %v", first, err)
			}
			request.DeclarationID, request.Payload = id, []byte(row.second)
			if _, err := s.Save(ctx, f.session, request, "open-document-second-"+row.class); err != nil {
				t.Fatal(err)
			}
			second, err := s.ReadProductivityDocument(ctx, f.session, id)
			if err != nil || second.RevisionID == first.RevisionID || !sameDocumentPayload(second.Payload, row.second) {
				t.Fatalf("reopen the next revision = %+v, %v", second, err)
			}
		})
	}
}

// The document read does not mask, so a payload the masking list hides a member
// of is refused whole.
func TestDocumentRefusesOpenPayloadsWithAMaskedMember(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, false)
	s := newOperatorFixtureService(f)
	ctx := context.Background()
	for _, row := range []struct {
		name, class, kind, origin, payload string
		want                               error
	}{
		{"a secret property", "management", reopenedPropertiesType, "operator", `{"deviceToken":"fixture"}`, ErrOperatorConflict},
		{"a nested secret property", "management", reopenedPropertiesType, "operator", `{"site":{"desks":[{"doorPIN":"fixture"}]}}`, ErrOperatorConflict},
		{"certificate data by payload type", "management", reopenedPropertiesType, "operator", `{"item":{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"fixture"}}`, ErrOperatorConflict},
		{"an undescribed secret in a package", "configuration", packageType, "operator", `{"ManifestURL":"https://example.test/p.plist","InstallBehavior":{"Password":"fixture"}}`, ErrOperatorConflict},
		{"the server's own package", "configuration", packageType, "agent_package", validPackage, ErrOperatorConflict},
		{"a property beyond the float64 range", "management", reopenedPropertiesType, "operator", `{"size":1e400}`, nil},
		{"a name that only mentions a secret word", "management", reopenedPropertiesType, "operator", `{"allowPasswordSharing":false}`, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			id, revision := uuid.New(), uuid.New()
			identifier := "com.example." + id.String()
			if row.origin == "agent_package" {
				identifier = agentPackagePrefix + id.String()
			}
			for _, statement := range []struct {
				query string
				args  []any
			}{
				{`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($1,$2,$3,$4,$5)`, []any{id, row.class, row.kind, identifier, row.origin}},
				{`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3)`, []any{revision, id, []byte(row.payload)}},
				{`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, []any{revision, id}},
			} {
				if _, err := f.harness.AdminPool().Exec(ctx, statement.query, statement.args...); err != nil {
					t.Fatal(err)
				}
			}
			document, err := s.ReadProductivityDocument(ctx, f.session, id.String())
			if !errors.Is(err, row.want) {
				t.Fatalf("read = %v, want %v", err, row.want)
			}
			if row.want != nil {
				reason := DocumentProtectedValues
				if row.origin != "operator" {
					reason = DocumentUnsupported
				}
				if !errors.Is(err, reason) {
					t.Fatalf("read did not explain the edit restriction: got %v, want %s", err, reason)
				}
			}
			if row.want != nil && document.Payload != nil {
				t.Fatal("a refused read returned the payload")
			}
		})
	}
}
