package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// The service-certificate step (fragment 1081) starts at the exact prior
// schema, adds the sealed challenge, configuration, revision and delivery
// tables, refuses any stored SCEP payload or foreign sealed InstallProfile
// body, and wraps the central audit_events constraints for the two
// mdm.service-certificate.* facts. The step is found by content, not id, so a
// renumbering at composition does not change what this proves.
func TestMDMServiceCertificatesMigrationAddsSealedChallengeCustody(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("CREATE TABLE mdm_service_certificate_challenges")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no service-certificate migration step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest || bytes.Contains(prior.SQL, []byte("mdm_service_certificate_")) {
		t.Fatal("service-certificate step predecessor is not the exact prior schema")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('foundation.started', clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	// An existing command row is kept (the CHECK is NOT VALID on old rows).
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile','<plist/>',clock_timestamp())`, uuid.New(), uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}

	userID, configuration := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID); err != nil {
		t.Fatal(err)
	}
	saved := `{"schemaVersion":1,"configurationId":"` + configuration.String() + `","revision":1,"challengeReplaced":true}`
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, occurred_at, data) VALUES ('mdm.service-certificate.configuration-saved', $1, clock_timestamp(), $2::jsonb)`, userID, saved); err != nil {
		t.Fatalf("configuration-saved fact refused: %v", err)
	}
	for name, data := range map[string]string{
		"challenge key": `{"schemaVersion":1,"configurationId":"` + configuration.String() + `","revision":1,"challengeReplaced":true,"challenge":"x"}`,
		"no revision":   `{"schemaVersion":1,"configurationId":"` + configuration.String() + `","challengeReplaced":true}`,
		"bad id":        `{"schemaVersion":1,"configurationId":"x","revision":1,"challengeReplaced":true}`,
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, occurred_at, data) VALUES ('mdm.service-certificate.configuration-saved', $1, clock_timestamp(), $2::jsonb)`, userID, data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('mdm.service-certificate.unlisted', clock_timestamp())`); err == nil {
		t.Fatal("unlisted service-certificate event accepted")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile','BREWMDM-SEALED:InstallProfile',clock_timestamp())`, uuid.New(), uuid.NewString()); err != nil {
		t.Fatalf("placeholder refused: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile','<string>com.apple.security.scep</string>',clock_timestamp())`, uuid.New(), uuid.NewString()); err == nil {
		t.Fatal("stored SCEP payload accepted")
	}
	// With every foreign key valid, only the settings CHECK can refuse a
	// revision whose settings carry a challenge key.
	challenge := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_service_certificate_challenges(id,dek_generation,aad_version,nonce,ciphertext,tag,created_by_user_id,created_at) VALUES($1,1,1,$2,$3,$4,$5,clock_timestamp())`, challenge, make([]byte, 12), []byte{1}, make([]byte, 16), userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_service_certificate_configurations(id,slug,created_by_user_id,created_at) VALUES($1,'lab-network',$2,clock_timestamp())`, configuration, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_service_certificate_revisions(configuration_id,revision,challenge_id,settings,created_by_user_id,created_at) VALUES($1,1,$2,'{"displayName":"x"}',$3,clock_timestamp())`, configuration, challenge, userID); err != nil {
		t.Fatalf("valid revision refused: %v", err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO mdm_service_certificate_revisions(configuration_id,revision,challenge_id,settings,created_by_user_id,created_at) VALUES($1,2,$2,'{"challenge":"x"}',$3,clock_timestamp())`, configuration, challenge, userID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "mdm_service_certificate_revisions_settings_check" {
		t.Fatalf("revision settings carrying a challenge = %v", err)
	}
	for table, update := range map[string]bool{
		"mdm_service_certificate_challenges": false, "mdm_service_certificate_configurations": false,
		"mdm_service_certificate_revisions": false, "mdm_service_certificate_deliveries": false,
	} {
		var selectOK, insertOK, updateOK, deleteOK, publicOK bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT has_table_privilege('brewmdm_app',$1,'SELECT'), has_table_privilege('brewmdm_app',$1,'INSERT'), has_table_privilege('brewmdm_app',$1,'UPDATE'), has_table_privilege('brewmdm_app',$1,'DELETE'), has_table_privilege('public',$1,'SELECT')`, table).Scan(&selectOK, &insertOK, &updateOK, &deleteOK, &publicOK); err != nil {
			t.Fatal(err)
		}
		if !selectOK || !insertOK || updateOK != update || deleteOK || publicOK {
			t.Errorf("%s privileges select=%v insert=%v update=%v delete=%v public=%v", table, selectOK, insertOK, updateOK, deleteOK, publicOK)
		}
	}
	var outcomeUpdate, revisionUpdate bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_service_certificate_deliveries','outcome','UPDATE'), has_column_privilege('brewmdm_app','mdm_service_certificate_deliveries','revision','UPDATE')`).Scan(&outcomeUpdate, &revisionUpdate); err != nil || !outcomeUpdate || revisionUpdate {
		t.Fatalf("delivery column privileges outcome=%v revision=%v %v", outcomeUpdate, revisionUpdate, err)
	}
}
