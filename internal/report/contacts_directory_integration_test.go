package report

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// AC5 (#1667): a queued digest is suppressed when the recipient's directory
// authority goes, through the real SCIM service, and when the provider
// namespace that qualified its subject is replaced. Neither later becomes a
// delivery to the old recipient.
func TestQueuedDigestIsSuppressedWhenTheLastSCIMMappingGoesOrTheNamespaceIsReplaced(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		invalidate func(ctx context.Context, t *testing.T, harness *testdb.Harness, user uuid.UUID)
	}{
		{"last SCIM mapping replaced", removeLastSCIMMapping},
		{"provider namespace replaced", replaceProviderNamespace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, harness, manager, contact, delivery := prepareDigestDelivery(t, "verified")
			user := contactUser(ctx, t, harness, contact)
			sender := &recordingDigestSender{}
			dispatcher := newTestDigestDispatcher(t, harness, manager, sender)
			tc.invalidate(ctx, t, harness, user)
			if err := dispatcher.Dispatch(ctx, delivery); err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if len(sender.messages) != 0 || digestRecipientState(ctx, t, harness, delivery.ReportDigestID, contact.String()) != "suppressed" {
				t.Fatalf("the queued recipient was not suppressed: sent %d", len(sender.messages))
			}
		})
	}
}

// removeLastSCIMMapping lets SCIM take over the recipient by its exact
// subject, map it through its only group, then drop it from that group: no
// mapped group means no console role (#1589).
func removeLastSCIMMapping(ctx context.Context, t *testing.T, harness *testdb.Harness, user uuid.UUID) {
	t.Helper()
	pool := harness.ApplicationPool()
	service, err := scim.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	credential := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,sha256('report-directory-test'),'active',clock_timestamp())`, credential); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scim_group_role_mappings (connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at) SELECT id,'operators','operator',$1,clock_timestamp(),clock_timestamp() FROM oidc_connections WHERE state='active'`, user); err != nil {
		t.Fatal(err)
	}
	actor := scim.Actor{CredentialID: credential.String()}
	saved, err := service.UpsertUser(ctx, actor, scim.User{ExternalID: "subject-" + user.String(), UserName: "recipient@example.test", Active: true})
	if err != nil {
		t.Fatalf("SCIM adopts the recipient: %v", err)
	}
	role := func() *string {
		t.Helper()
		var value *string
		if err := pool.QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=u.id) FROM users u WHERE u.id=$1`, user).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if _, err := service.ReplaceGroup(ctx, actor, scim.Group{ID: "operators", DisplayName: "operators", Members: []string{saved.ID}}); err != nil {
		t.Fatal(err)
	}
	if got := role(); got == nil || *got != "operator" {
		t.Fatalf("mapped recipient role = %v, want operator", got)
	}
	if _, err := service.ReplaceGroup(ctx, actor, scim.Group{ID: "operators", DisplayName: "operators"}); err != nil {
		t.Fatal(err)
	}
	if got := role(); got != nil {
		t.Fatalf("recipient role after its last mapping went = %q, want none", *got)
	}
}

// replaceProviderNamespace retires the connection that qualified the
// recipient's subject and binds the same subject and user in its replacement,
// as a deployment apply with a new client does. The old contact belongs to the
// retired namespace; the new identity has no contact until it verifies one.
func replaceProviderNamespace(ctx context.Context, t *testing.T, harness *testdb.Harness, user uuid.UUID) {
	t.Helper()
	pool := harness.ApplicationPool()
	var previous uuid.UUID
	if err := pool.QueryRow(ctx, `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE state='active' RETURNING id`).Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `WITH replacement AS (INSERT INTO oidc_connections (issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,trust_digest) SELECT issuer,'replacement-client',client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,false,1,config_digest,trust_digest FROM oidc_connections WHERE id=$1 RETURNING id, issuer) INSERT INTO oidc_identities (connection_id,issuer,subject,user_id) SELECT id, issuer, 'subject-' || $2::text, $2::uuid FROM replacement`, previous, user); err != nil {
		t.Fatal(err)
	}
}

// Until a deployment applies startup trust, the prior composition keeps its
// local report addresses. Applying it is one way: a local address is suppressed
// and stays so when the bound connection is later retired.
func TestLocalContactsDeliverUntilStartupTrustIsApplied(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, connection, want string
		sent                   int
	}{
		{"prior composition", `UPDATE oidc_connections SET trust_digest=NULL`, "sent", 1},
		{"startup trust applied", `UPDATE oidc_connections SET trust_digest=sha256('trust')`, "suppressed", 0},
		{"bound connection retired", `UPDATE oidc_connections SET trust_digest=sha256('trust'),state='disabled',disabled_at=clock_timestamp()`, "suppressed", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, harness, manager, contact, delivery := prepareDigestDelivery(t, "verified")
			for _, statement := range []string{
				`UPDATE user_email_identities SET source='local',oidc_identity_id=NULL,state='active' WHERE source='oidc'`, tc.connection,
			} {
				if _, err := harness.AdminPool().Exec(ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
			sender := &recordingDigestSender{}
			if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil {
				t.Fatal(err)
			}
			if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, contact.String()); got != tc.want || len(sender.messages) != tc.sent {
				t.Fatalf("state %q with %d sent, want %q with %d", got, len(sender.messages), tc.want, tc.sent)
			}
		})
	}
}
