package policy

import (
	"context"
	"errors"
	"testing"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Policy activation is routine authoring (#1668): under OIDC session authority
// an Owner activates half an hour after sign-in with no local credential at
// all, and a native passkey Owner cannot.
func TestActivateUnderOIDCSessionAuthority(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	background := context.Background()
	owner := seedPolicyOwner(background, t, harness, "owner", "general", true, false)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	input := testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(background, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE brewmdm_instance_identity SET public_origin = 'https://control.example.test' WHERE singleton`)
	if _, err := service.Activate(background, testActivationRequest(t, owner, 0, "unsigned-owner", input)); !errors.Is(err, ErrActivationForbidden) {
		t.Fatalf("Owner with no identity = %v, want forbidden", err)
	}
	identity := testdb.EnsureIdentity(background, t, harness.ApplicationPool(), owner.userID)
	exec(`UPDATE sessions SET oidc_identity_id = $2, fresh_at = clock_timestamp() - interval '30 minutes' WHERE id = $1`, owner.sessionID, identity)
	if receipt, err := service.Activate(background, testActivationRequest(t, owner, 0, "oidc-owner", input)); err != nil || receipt.Revision != 1 || receipt.ActivatedByOwnerUserID != owner.userID {
		t.Fatalf("OIDC Owner = %#v, %v", receipt, err)
	}
	exec(`INSERT INTO access_assignments(user_id,role,limited) VALUES ($1,'auditor',false)`, owner.userID)
	if receipt, err := service.Activate(background, testActivationRequest(t, owner, 1, "oidc-owner-and-auditor", input)); err != nil || receipt.Revision != 2 || receipt.ActivatedByOwnerUserID != owner.userID {
		t.Fatalf("OIDC Owner and Auditor = %#v, %v", receipt, err)
	}
	exec(`UPDATE access_assignments SET role = 'admin' WHERE user_id = $1 AND role='owner'`, owner.userID)
	if receipt, err := service.Activate(background, testActivationRequest(t, owner, 2, "oidc-admin", input)); err != nil || receipt.Revision != 3 || receipt.ActivatedByOwnerUserID != owner.userID {
		t.Fatalf("OIDC Admin and Auditor = %#v, %v", receipt, err)
	}
	exec(`DELETE FROM access_assignments WHERE user_id=$1 AND role='admin'`, owner.userID)
	if _, err := service.Activate(background, testActivationRequest(t, owner, 3, "oidc-auditor", input)); !errors.Is(err, ErrActivationForbidden) {
		t.Fatalf("OIDC Auditor = %v, want forbidden", err)
	}
}

// The publish entry of a code apply decides its own minter (#1668): an Owner
// with a live identity publishes, and no identity, an ended identity, an unbound
// connection or a lost role does not stand in for one.
func TestPublishForFleetApplyTxUnderOIDCSessionAuthority(t *testing.T) {
	t.Parallel()
	harness := startCompletePolicySchema(t)
	background := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	owner := seedPolicyOwner(background, t, harness, "owner", "general", true, true)
	unsigned := seedPolicyOwner(background, t, harness, "owner", "general", true, false)
	token := seedApplyToken(background, t, harness, owner.userID, true, "fleet-config:apply")
	unsignedToken := seedApplyToken(background, t, harness, unsigned.userID, true, "fleet-config:apply")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(background, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(ctx context.Context, token, minter, label string) error {
		t.Helper()
		tx, err := harness.ApplicationPool().Begin(background)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(background) }()
		_, err = service.PublishForFleetApplyTx(ctx, tx, fleetApplyActivation(t, token, minter, label))
		return err
	}
	if err := publish(background, token, owner.userID, "signed in"); err != nil {
		t.Errorf("OIDC Owner = %v", err)
	}
	if err := publish(background, unsignedToken, unsigned.userID, "unsigned"); !errors.Is(err, ErrActivationForbidden) {
		t.Errorf("Owner with no identity = %v, want forbidden", err)
	}
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, owner.userID)
	if err := publish(background, token, owner.userID, "now admin"); err != nil {
		t.Fatalf("same token after Owner became Admin: %v", err)
	}
	for _, change := range [][2]string{
		{`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp()`, `UPDATE oidc_identities SET state = 'active', disabled_at = NULL`},
		{`UPDATE oidc_connections SET state = 'disabled', disabled_at = clock_timestamp()`, `UPDATE oidc_connections SET state = 'active', disabled_at = NULL`},
		{`UPDATE oidc_connections SET trust_digest = NULL`, `UPDATE oidc_connections SET trust_digest = sha256('trust')`},
		{`UPDATE access_assignments SET role = 'operator' WHERE role = 'admin'`, `UPDATE access_assignments SET role = 'owner' WHERE role = 'operator'`},
	} {
		exec(change[0])
		if err := publish(background, token, owner.userID, change[0]); !errors.Is(err, ErrActivationForbidden) {
			t.Errorf("after %q = %v, want forbidden", change[0], err)
		}
		exec(change[1])
	}
	exec(`INSERT INTO access_assignments(user_id,role,limited) VALUES ($1,'auditor',false)`, owner.userID)
	if err := publish(background, token, owner.userID, "restored"); err != nil {
		t.Errorf("restored OIDC Owner = %v", err)
	}
}
