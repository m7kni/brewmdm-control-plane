package schema_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	macCustody   = "system-keychain-root-helper/v1"
	linuxCustody = "root-key-file-root-signer/v1"
	macPrefix    = "/opt/homebrew"
	linuxPrefix  = "/home/linuxbrew/.linuxbrew"
)

// A claim, a token and an endpoint each store one whole platform and custody
// pair. Stored rows stay macOS, and no custody is inferred for an endpoint that
// recorded none.
func TestEnrolmentCustodyMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("-- There are two custody rows, each a whole:"))
	})
	if index < 1 {
		t.Fatal("missing the enrolment custody transition in the migration chain")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	app, admin := h.ApplicationPool(), h.AdminPool()

	// A populated predecessor: one claim, one token and one enrolled Mac.
	claim, token, mac := uuid.New(), uuid.New(), uuid.New()
	const insertClaim = `INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,
		public_key,key_fingerprint,proposed_name,endpoint_update_variant,device_identity_custody,status,created_at,expires_at`
	const claimValues = `VALUES($1,gen_random_uuid(),gen_random_uuid(),'secret','locator','key',sha256('key'),'fixture','test',$2,'pending',
		clock_timestamp(),clock_timestamp()+interval '1 hour'`
	mustExec(ctx, t, app, insertClaim+`) `+claimValues+`)`, claim, macCustody)
	const insertEndpoint = `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix`
	const endpointValues = `VALUES($1,$1::uuid::text,'test','active',gen_random_uuid(),clock_timestamp(),$2,$3`
	mustExec(ctx, t, app, insertEndpoint+`) `+endpointValues+`)`, mac, "macos", macPrefix)
	insertToken := func(id uuid.UUID, columns, values string, args ...any) error {
		tx, err := admin.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// The minting Owner, group and instance are not what this test proves.
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO preauthorized_enrollment_authorizations(id,mint_batch_id,instance_id,lookup_key_version,
			lookup_mac,minted_by_user_id,minted_by_session_id,endpoint_update_variant,target_group_id,created_at,expires_at`+columns+`)
			VALUES($1,gen_random_uuid(),gen_random_uuid(),1,sha256(uuid_send($1)),gen_random_uuid(),gen_random_uuid(),'test',gen_random_uuid(),$2,$3`+values+`)`,
			append([]any{id, time.Now(), time.Now().Add(time.Hour)}, args...)...); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if err := insertToken(token, "", ""); err != nil {
		t.Fatalf("seed token: %v", err)
	}
	const stored = `SELECT jsonb_build_object(
		'claim',(SELECT to_jsonb(c)-'platform'-'initiation_version' FROM device_enrollment_claims c WHERE c.id=$1),
		'token',(SELECT to_jsonb(a) FROM preauthorized_enrollment_authorizations a WHERE a.id=$2),
		'mac',(SELECT to_jsonb(e)-'device_identity_custody'-'device_identity_custody_class' FROM managed_endpoints e WHERE e.id=$3))::text`
	read := func(query string, args ...any) string {
		t.Helper()
		var value string
		if err := admin.QueryRow(ctx, query, args...).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := read(stored, claim, token, mac)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	if after := read(stored, claim, token, mac); after != before {
		t.Fatalf("stored rows changed\n got: %s\nwant: %s", after, before)
	}
	if got := read(`SELECT platform||' '||initiation_version FROM device_enrollment_claims WHERE id=$1`, claim); got != "macos 2" {
		t.Errorf("stored claim = %q, want a version 2 macOS claim", got)
	}
	if got := read(`SELECT platform||' '||device_identity_custody FROM preauthorized_enrollment_authorizations WHERE id=$1`, token); got != "macos "+macCustody {
		t.Errorf("stored token = %q, want macOS", got)
	}
	if got := read(`SELECT coalesce(device_identity_custody,'none')||' '||device_identity_custody_class FROM managed_endpoints WHERE id=$1`, mac); got != "none unknown" {
		t.Errorf("stored endpoint custody = %q, want none recorded", got)
	}

	const refused = "23514"
	for _, row := range []struct {
		name, custody, platform string
		version                 int
		code                    string
	}{
		{"macOS version 2", macCustody, "macos", 2, ""},
		{"macOS version 3", macCustody, "macos", 3, ""},
		{"Linux version 3", linuxCustody, "linux", 3, ""},
		{"Linux version 2", linuxCustody, "linux", 2, refused},
		{"Linux with the Mac custody", macCustody, "linux", 3, refused},
		{"macOS with the Linux custody", linuxCustody, "macos", 3, refused},
		{"unknown version", macCustody, "macos", 4, refused},
		{"unknown platform", macCustody, "windows", 3, refused},
	} {
		_, err := app.Exec(ctx, insertClaim+`,platform,initiation_version) `+claimValues+`,$3,$4)`, uuid.New(), row.custody, row.platform, row.version)
		wantCode(t, "claim: "+row.name, err, row.code)
	}
	// A writer that names only the Linux custody has not named the platform.
	_, err := app.Exec(ctx, insertClaim+`) `+claimValues+`)`, uuid.New(), linuxCustody)
	wantCode(t, "claim: Linux custody and no platform", err, refused)

	for _, row := range []struct{ name, platform, custody, code string }{
		{"macOS", "macos", macCustody, ""},
		{"Linux", "linux", linuxCustody, ""},
		{"Linux with the Mac custody", "linux", macCustody, refused},
		{"macOS with the Linux custody", "macos", linuxCustody, refused},
		{"unknown platform", "windows", macCustody, refused},
	} {
		err := insertToken(uuid.New(), ",platform,device_identity_custody", ",$4,$5", row.platform, row.custody)
		wantCode(t, "token: "+row.name, err, row.code)
	}

	for _, row := range []struct {
		name, platform, prefix string
		custody                any
		class, code            string
	}{
		{"macOS", "macos", macPrefix, macCustody, "software-unattested", ""},
		{"Linux", "linux", linuxPrefix, linuxCustody, "software-unattested", ""},
		{"no custody recorded", "macos", macPrefix, nil, "unknown", ""},
		{"Linux with the Mac custody", "linux", linuxPrefix, macCustody, "software-unattested", refused},
		{"macOS with the Linux custody", "macos", macPrefix, linuxCustody, "software-unattested", refused},
		{"known class and no custody", "macos", macPrefix, nil, "software-unattested", refused},
		{"custody and an unknown class", "macos", macPrefix, macCustody, "unknown", refused},
		{"stronger class than the key has", "macos", macPrefix, macCustody, "hardware-attested", refused},
		{"Linux under the Mac prefix", "linux", macPrefix, nil, "unknown", refused},
		{"Linux under another prefix", "linux", "/usr/local", nil, "unknown", refused},
	} {
		_, err := app.Exec(ctx, insertEndpoint+`,device_identity_custody,device_identity_custody_class) `+endpointValues+`,$4,$5)`,
			uuid.New(), row.platform, row.prefix, row.custody, row.class)
		wantCode(t, "endpoint: "+row.name, err, row.code)
	}

	for prefix, code := range map[string]string{linuxPrefix: "", "/usr/local": refused, macPrefix: refused} {
		_, err := app.Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,platform,homebrew_prefix,
			purpose,status,issued_at,expires_at) VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'challenge','body','linux',$1,
			'claim-consumption','pending',clock_timestamp(),clock_timestamp()+interval '1 hour')`, prefix)
		wantCode(t, "challenge: Linux under "+prefix, err, code)
	}
}
