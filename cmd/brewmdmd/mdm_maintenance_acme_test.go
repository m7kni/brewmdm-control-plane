package main

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestMDMMaintenanceSweepsACMEResidue(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startFragmentSchemaHarness(t).ApplicationPool()
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_acme_nonces(nonce_sha256,expires_at)
 VALUES(sha256('expired'),clock_timestamp()-interval '1 minute')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_acme_accounts(id,jwk_thumbprint,jwk_json,created_at)
 VALUES(gen_random_uuid(),sha256('unused'),'{}',clock_timestamp()-interval '2 hours')`); err != nil {
		t.Fatal(err)
	}
	if err := service.(*periodicMDMMaintenanceRunner).sweep(ctx); err != nil {
		t.Fatal(err)
	}
	var nonce, account bool
	if err := pool.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM mdm_acme_nonces WHERE nonce_sha256=sha256('expired')),
 EXISTS(SELECT FROM mdm_acme_accounts WHERE jwk_thumbprint=sha256('unused'))`).Scan(&nonce, &account); err != nil {
		t.Fatal(err)
	}
	if nonce || account {
		t.Fatalf("after maintenance expired nonce remains=%t, old unused account remains=%t", nonce, account)
	}
}
