package scim

import (
	"testing"

	"github.com/google/uuid"
)

// A changed issuer is a new namespace (#1667 AC2): after a deployment replaces
// the issuer, the same externalId correlates only with the subject under the
// new issuer. It never reaches the old issuer's identity or actor, and the old
// directory rows stay as isolated history.
func TestSCIMUnderAChangedIssuerCorrelatesOnlyWithTheNewIssuer(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	d.mapping("admins", "admin")
	old := d.mustUpsert("moved-subject")
	oldUser := d.userOf(old.ID)
	d.members("admins", old.ID)
	d.wantRole(oldUser, "admin")
	oldIssuer := d.issuer

	const newIssuer = "https://replacement-issuer.example.test"
	d.exec("UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()")
	var next uuid.UUID
	if err := d.h.ApplicationPool().QueryRow(d.ctx, "INSERT INTO oidc_connections (issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest) SELECT $2,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,$2 || '/discovery',discovery_document_digest,$2 || '/authorize',$2 || '/token',$2 || '/jwks',false,1,config_digest FROM oidc_connections WHERE id=$1 RETURNING id", d.connection, newIssuer).Scan(&next); err != nil {
		t.Fatal(err)
	}
	d.connection, d.issuer = next, newIssuer
	d.rotateCredential()

	current := d.mustUpsert("moved-subject")
	currentUser := d.userOf(current.ID)
	if currentUser == oldUser || current.ID == old.ID {
		t.Fatal("a changed issuer correlated the old issuer's actor")
	}
	if d.count("SELECT count(*) FROM scim_identities s JOIN oidc_identities i ON i.id=s.oidc_identity_id WHERE s.id=$1 AND i.issuer=$2 AND i.subject='moved-subject' AND i.connection_id=$3 AND s.oidc_issuer=$2", current.ID, newIssuer, next) != 1 {
		t.Fatal("the new SCIM identity is not bound to the subject under the new issuer")
	}
	// No mapping in the new namespace yet: no role (#1589), and the old
	// mapping is not inherited.
	d.wantRole(currentUser, "")
	if d.count("SELECT count(*) FROM oidc_identities WHERE issuer=$1 AND subject='moved-subject' AND user_id=$2", oldIssuer, oldUser) != 1 {
		t.Fatal("the old issuer's identity was rebound or removed")
	}
}
