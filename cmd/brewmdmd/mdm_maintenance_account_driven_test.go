package main

import (
	"fmt"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// Maintenance removes an account-driven enrolment that can no longer be
// finished. It keeps one that a person or a device may still finish, and the
// record of one that was.
func TestMDMMaintenanceSweepsUnfinishedAccountDrivenEnrolments(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startFragmentSchemaHarness(t).ApplicationPool()
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const person = "00000000-0000-4000-8000-0000000000a1"
	const connection = "00000000-0000-4000-8000-0000000000a2"
	const identity = "00000000-0000-4000-8000-0000000000a3"
	const directory = "00000000-0000-4000-8000-0000000000a4"
	const account = "person@directory.example"
	exec(`INSERT INTO users(id,role,state) VALUES($1,NULL,'active')`, person)
	exec(`INSERT INTO oidc_connections(id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest)
 VALUES($1,'https://issuer.example.test','fixture','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('discovery'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('config'))`, connection)
	exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES($1,$2,'https://issuer.example.test','person',$3)`, identity, connection, person)
	exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at,connection_id)
 VALUES($1,'person',$2,$3,$4,'https://issuer.example.test','person',true,clock_timestamp(),clock_timestamp(),$5)`, directory, account, person, identity, connection)
	enrolments := []struct {
		name, state, signIn, token string
		kept                       bool
	}{
		{"sign-in expired", "challenged", "2 seconds", "", false},
		{"sign-in open", "challenged", "9 minutes", "", true},
		{"token open after the sign-in expired", "authenticated", "2 seconds", "9 minutes", true},
		{"token expired", "authenticated", "2 seconds", "2 seconds", false},
		{"finished", "redeemed", "2 seconds", "2 seconds", true},
	}
	ids := make([]string, len(enrolments))
	for i, enrolment := range enrolments {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
		ids[i] = id
		exec(`INSERT INTO mdm_account_driven_ceremonies(id,state,mode,model_family,request_sha256,signer_sha256,anchor_sha256,start_sha256,expires_at)
 VALUES($1,'challenged','ADDE','Mac',sha256('request'),sha256('signer'),sha256('anchor'),sha256($2::text::bytea),clock_timestamp()+$3::text::interval)`, id, enrolment.name, enrolment.signIn)
		if enrolment.state == "challenged" {
			continue
		}
		exec(`UPDATE mdm_account_driven_ceremonies SET state='started',start_sha256=NULL,browser_sha256=sha256($2::text::bytea),account=$3 WHERE id=$1`, id, enrolment.name, account)
		exec(`UPDATE mdm_account_driven_ceremonies SET state='authenticated',oidc_identity_id=$2,user_id=$3,scim_identity_id=$4,
 token_sha256=sha256($5::text::bytea),token_expires_at=clock_timestamp()+$6::text::interval WHERE id=$1`, id, identity, person, directory, enrolment.name, enrolment.token)
		if enrolment.state == "authenticated" {
			continue
		}
		exec(`INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES(sha256('challenge'),clock_timestamp()+interval '1 hour')`)
		exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_kind,rights_mask) VALUES(sha256('challenge'),'declared-mask',8191)`)
		exec(`UPDATE mdm_account_driven_ceremonies SET state='redeemed',challenge_sha256=sha256('challenge') WHERE id=$1`, id)
		exec(`INSERT INTO mdm_account_driven_issuances(challenge_sha256,rights_kind,rights_mask,ceremony_id,mode,account,oidc_identity_id,user_id)
 VALUES(sha256('challenge'),'declared-mask',8191,$1,'ADDE',$2,$3,$4)`, id, account, identity, person)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// The table's own rules forbid a row that starts expired.
	if _, err := pool.Exec(ctx, `SELECT pg_sleep_until(max(CASE WHEN token_expires_at<expires_at+interval '1 minute' THEN token_expires_at ELSE expires_at END)+interval '10 milliseconds')
 FROM mdm_account_driven_ceremonies WHERE expires_at<clock_timestamp()+interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if err := service.(*periodicMDMMaintenanceRunner).sweep(ctx); err != nil {
		t.Fatal(err)
	}
	for i, enrolment := range enrolments {
		var kept bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_account_driven_ceremonies WHERE id=$1)`, ids[i]).Scan(&kept); err != nil {
			t.Fatal(err)
		}
		if kept != enrolment.kept {
			t.Errorf("%s: kept=%t, want %t", enrolment.name, kept, enrolment.kept)
		}
	}
}
