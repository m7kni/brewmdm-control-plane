package schema_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const enrolmentIssuerPredecessor = "8618e7ec0bc9fe41e13db3b9ea6024cd002c01be745887e8eeb6537a30ad413e"

// #4355, #4356: an external enrolment issuer is saved as a draft, activated and
// retired, and never moves back. A one-time token names the issuer it was
// reserved for, so the built-in paths cannot spend it. The application may
// not delete an issuer, edit one, or move a token to another issuer.
func TestEnrolmentIssuerMigration285(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "285" })
	if index < 1 || current.Steps[index-1].ID != "284" || current.Steps[index].FromDigest != enrolmentIssuerPredecessor {
		t.Fatal("missing enrolment issuer transition from 284 to 285")
	}
	limits, err := adminapi.EnrolmentIssuerLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	nameLimit := int(limits.DisplayNameCharacters) // #nosec G115 -- the limits parser bounds every value below MaxInt32.
	hostLimit := int(limits.URLBytes)              // #nosec G115 -- the limits parser bounds every value below MaxInt32.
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
	migration, app := h.MigrationPool(), h.ApplicationPool()
	exec := func(sql string, args ...any) error {
		_, err := app.Exec(ctx, sql, args...)
		return err
	}
	token := func(label string) []byte {
		sum := sha256.Sum256([]byte(label))
		return sum[:]
	}

	// Tokens reserved before the migration keep their protocol and gain no issuer.
	actor := uuid.New()
	mustExec(ctx, t, migration, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	mustExec(ctx, t, app, `INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES($1,clock_timestamp()+interval '15 minutes')`, token("built-in"))
	mustExec(ctx, t, app, `INSERT INTO mdm_scep_challenges(digest,expires_at,protocol) VALUES($1,clock_timestamp()+interval '15 minutes','acme')`, token("attested"))
	requireReaderSetError(t, "external token before the migration",
		exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,protocol) VALUES($1,clock_timestamp()+interval '15 minutes','scep-external')`, token("early")),
		"23514", "mdm_scep_challenges_protocol_check", "")
	before := curatedAuditPredicates(t, h)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	for name, after := range curatedAuditPredicates(t, h) {
		lines := strings.Split(after, "\n")
		kept := slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
			return strings.Contains(line, "'mdm.enrolment-issuer.saved'::text") && strings.Contains(line, "'mdm.enrolment.external-identity-issued'::text")
		})
		if len(lines)-len(kept) != 1 || strings.Join(kept, "\n") != before[name] {
			t.Errorf("%s did not preserve every predecessor audit clause", name)
		}
	}
	var builtIn, attested int
	if err := app.QueryRow(ctx, `SELECT count(*) FILTER (WHERE digest=$1 AND protocol='scep' AND issuer_id IS NULL AND upstream_attempted_at IS NULL),
 count(*) FILTER (WHERE digest=$2 AND protocol='acme' AND issuer_id IS NULL AND upstream_attempted_at IS NULL)
 FROM mdm_scep_challenges`, token("built-in"), token("attested")).Scan(&builtIn, &attested); err != nil || builtIn != 1 || attested != 1 {
		t.Fatalf("tokens reserved before the migration: built-in=%d attested=%d (%v)", builtIn, attested, err)
	}

	// One draft and one active issuer at most, bounded as the limits file says.
	const insertIssuer = `INSERT INTO mdm_enrolment_issuers(id,kind,state,display_name,url_scheme,url_host,
 connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,
 trust_anchor_der,trust_anchor_sha256,trust_not_after,saved_by_user_id,saved_at)
 VALUES($1,$2,'draft',$3,$4,$5,1,1,$6,$7,$8,$9,$10,clock_timestamp()+interval '1 year',$11,clock_timestamp())`
	draft := func(id uuid.UUID, kind, name, scheme, host string) error {
		return exec(insertIssuer, id, kind, name, scheme, host, make([]byte, 12), []byte{1}, make([]byte, 16), []byte{0x30}, make([]byte, 32), actor)
	}
	discard := func() int {
		t.Helper()
		var discarded int
		if err := app.QueryRow(ctx, `SELECT discard_draft_mdm_enrolment_issuer()`).Scan(&discarded); err != nil {
			t.Fatalf("discard the draft: %v", err)
		}
		return discarded
	}
	const host = "ca.example.test"
	first, second := uuid.New(), uuid.New()
	wantCode(t, "save a draft", draft(first, "external-scep", "Fixture CA", "https", host), "")
	wantCode(t, "second draft", draft(uuid.New(), "external-scep", "Fixture CA", "https", host), "23505")
	if discard() != 1 {
		t.Fatal("the application could not discard its draft")
	}
	for _, refused := range []struct{ name, kind, display, scheme, host string }{
		{"unknown kind", "external-est", "Fixture CA", "https", host},
		{"empty display name", "external-scep", "", "https", host},
		{"display name over the limit", "external-scep", strings.Repeat("n", nameLimit+1), "https", host},
		{"unknown scheme", "external-scep", "Fixture CA", "ftp", host},
		{"empty host", "external-scep", "Fixture CA", "https", ""},
		{"host over the limit", "external-scep", "Fixture CA", "https", strings.Repeat("h", hostLimit+1)},
	} {
		wantCode(t, refused.name, draft(uuid.New(), refused.kind, refused.display, refused.scheme, refused.host), "23514")
	}
	wantCode(t, "display name and host at their limits", draft(first, "external-scep", strings.Repeat("n", nameLimit), "http", strings.Repeat("h", hostLimit)), "")

	// The state only moves forward, and the application cannot edit or delete.
	const activate = `UPDATE mdm_enrolment_issuers SET state='active',activated_by_user_id=$2,activated_at=clock_timestamp() WHERE id=$1`
	const retire = `UPDATE mdm_enrolment_issuers SET state='retired',retired_by_user_id=$2,retired_at=clock_timestamp() WHERE id=$1`
	wantCode(t, "activate without an actor", exec(`UPDATE mdm_enrolment_issuers SET state='active',activated_at=clock_timestamp() WHERE id=$1`, first), "23514")
	wantCode(t, "activate the draft", exec(activate, first, actor), "")
	wantCode(t, "active issuer back to draft", exec(`UPDATE mdm_enrolment_issuers SET state='draft',activated_by_user_id=NULL,activated_at=NULL WHERE id=$1`, first), "23514")
	if discard() != 0 {
		t.Fatal("discard removed an issuer that is not a draft")
	}
	wantCode(t, "draft beside the active issuer", draft(second, "external-scep", "Replacement CA", "https", host), "")
	wantCode(t, "second active issuer", exec(activate, second, actor), "23505")
	wantCode(t, "retire without a time", exec(`UPDATE mdm_enrolment_issuers SET state='retired' WHERE id=$1`, first), "23514")
	wantCode(t, "retire the active issuer", exec(retire, first, actor), "")
	wantCode(t, "activate the replacement", exec(activate, second, actor), "")
	wantCode(t, "retired issuer back to active", exec(`UPDATE mdm_enrolment_issuers SET state='active',retired_by_user_id=NULL,retired_at=NULL WHERE id=$1`, first), "23514")
	wantCode(t, "application renames an issuer", exec(`UPDATE mdm_enrolment_issuers SET display_name='Other' WHERE id=$1`, second), "42501")
	wantCode(t, "application deletes an issuer", exec(`DELETE FROM mdm_enrolment_issuers WHERE id=$1`, first), "42501")

	// A token names its issuer exactly when it is an external token.
	const reserve = `INSERT INTO mdm_scep_challenges(digest,expires_at,protocol,issuer_id) VALUES($1,clock_timestamp()+interval '15 minutes',$2,$3)`
	var none *uuid.UUID
	wantCode(t, "external token for the active issuer", exec(reserve, token("external"), "scep-external", second), "")
	requireReaderSetError(t, "external token without an issuer", exec(reserve, token("no-issuer"), "scep-external", none), "23514", "mdm_scep_challenges_issuer_check", "")
	requireReaderSetError(t, "built-in token naming an issuer", exec(reserve, token("built-in-issuer"), "scep", second), "23514", "mdm_scep_challenges_issuer_check", "")
	requireReaderSetError(t, "attested token naming an issuer", exec(reserve, token("attested-issuer"), "acme", second), "23514", "mdm_scep_challenges_issuer_check", "")
	wantCode(t, "token for an unknown issuer", exec(reserve, token("unknown"), "scep-external", uuid.New()), "23503")
	wantCode(t, "unknown protocol", exec(reserve, token("other"), "est", none), "23514")
	wantCode(t, "application claims an upstream attempt", exec(`UPDATE mdm_scep_challenges SET upstream_attempted_at=clock_timestamp() WHERE digest=$1`, token("external")), "")
	wantCode(t, "application moves a token to another issuer", exec(`UPDATE mdm_scep_challenges SET issuer_id=$2 WHERE digest=$1`, token("external"), first), "42501")

	// An identity names its issuer at insert and never afterwards; a renewal
	// attempt may target the external protocol.
	var shaped bool
	if err := app.QueryRow(ctx, `SELECT has_column_privilege('public.mdm_scep_identities','issuer_id','INSERT')
 AND NOT has_column_privilege('public.mdm_scep_identities','issuer_id','UPDATE')
 AND NOT (SELECT attnotnull FROM pg_attribute WHERE attrelid='public.mdm_scep_identities'::regclass AND attname='issuer_id')
 AND EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='public.mdm_scep_identities'::regclass AND contype='f'
   AND confrelid='public.mdm_enrolment_issuers'::regclass)
 AND (SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='public.mdm_identity_renewal_attempts'::regclass
   AND conname='mdm_identity_renewal_attempts_target_protocol_check') LIKE '%scep-external%'`).Scan(&shaped); err != nil || !shaped {
		t.Fatalf("identity issuer column and renewal target protocol: %v", err)
	}

	// Health is one mutable row for each issuer, with a closed cause.
	const health = `INSERT INTO mdm_enrolment_issuer_health(issuer_id,last_failure_at,last_failure_cause,consecutive_failures) VALUES($1,clock_timestamp(),$2,$3)`
	wantCode(t, "unknown failure cause", exec(health, second, "other", 1), "23514")
	wantCode(t, "negative failure count", exec(health, second, "timeout", -1), "23514")
	wantCode(t, "health of an unknown issuer", exec(health, uuid.New(), "timeout", 1), "23503")
	wantCode(t, "record a failure", exec(health, second, "timeout", 1), "")
	wantCode(t, "second health row", exec(health, second, "timeout", 1), "23505")
	wantCode(t, "record an issuance", exec(`UPDATE mdm_enrolment_issuer_health SET last_issued_at=clock_timestamp(),last_issued_lifetime_seconds=31536000,consecutive_failures=0 WHERE issuer_id=$1`, second), "")
	wantCode(t, "zero lifetime", exec(`UPDATE mdm_enrolment_issuer_health SET last_issued_lifetime_seconds=0 WHERE issuer_id=$1`, second), "23514")
	wantCode(t, "application deletes a health row", exec(`DELETE FROM mdm_enrolment_issuer_health WHERE issuer_id=$1`, second), "42501")

	// A certificate to revoke at the CA is noted once and never edited.
	const leaf = `INSERT INTO mdm_enrolment_issuer_unrecorded_leaves(certificate_sha256,issuer_id,serial,not_after,cause)
 VALUES($1,$2,$3,clock_timestamp()+interval '1 year',$4)`
	wantCode(t, "note a refused certificate", exec(leaf, token("leaf"), second, []byte{1}, "refused-leaf"), "")
	wantCode(t, "note the same certificate twice", exec(leaf, token("leaf"), second, []byte{1}, "record-failed"), "23505")
	wantCode(t, "note a certificate that could not be recorded", exec(leaf, token("unrecorded"), second, make([]byte, 20), "record-failed"), "")
	wantCode(t, "unknown cause", exec(leaf, token("leaf-cause"), second, []byte{1}, "other"), "23514")
	wantCode(t, "empty serial", exec(leaf, token("leaf-empty"), second, []byte{}, "refused-leaf"), "23514")
	wantCode(t, "serial over twenty octets", exec(leaf, token("leaf-long"), second, make([]byte, 21), "refused-leaf"), "23514")
	wantCode(t, "short certificate digest", exec(leaf, make([]byte, 31), second, []byte{1}, "refused-leaf"), "23514")
	wantCode(t, "application edits a noted certificate", exec(`UPDATE mdm_enrolment_issuer_unrecorded_leaves SET cause='record-failed'`), "42501")
	wantCode(t, "application deletes a noted certificate", exec(`DELETE FROM mdm_enrolment_issuer_unrecorded_leaves`), "42501")

	// The audit facts are closed: an Owner's change names the CA's host and
	// the root's fingerprint, and the server records each identity itself.
	const event = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`
	const ownerCheck, issuedCheck = "audit_events_mdm_enrolment_issuer_check", "audit_events_mdm_enrolment_external_identity_check"
	fingerprint := strings.Repeat("a", 64)
	change := func(issuer uuid.UUID, more string) string {
		return fmt.Sprintf(`{"schemaVersion":1,"issuerId":%q,"urlHost":%q,"trustAnchorSha256":%q%s}`, issuer.String(), host, fingerprint, more)
	}
	issued := func(issuer uuid.UUID, more string) string {
		return fmt.Sprintf(`{"schemaVersion":1,"issuerId":%q,"certificateSha256":%q%s}`, issuer.String(), fingerprint, more)
	}
	previous := `,"previousIssuerId":"` + first.String() + `"`
	var system *uuid.UUID
	for _, probe := range []struct {
		name, kind string
		actor      *uuid.UUID
		subject    uuid.UUID
		data       string
		refusedBy  string
	}{
		{"saved", "mdm.enrolment-issuer.saved", &actor, second, change(second, ""), ""},
		{"first activation", "mdm.enrolment-issuer.activated", &actor, first, change(first, ""), ""},
		{"activation that replaces an issuer", "mdm.enrolment-issuer.activated", &actor, second, change(second, previous), ""},
		{"retired", "mdm.enrolment-issuer.retired", &actor, first, change(first, ""), ""},
		{"saved naming a previous issuer", "mdm.enrolment-issuer.saved", &actor, second, change(second, previous), ownerCheck},
		{"retired naming a previous issuer", "mdm.enrolment-issuer.retired", &actor, second, change(second, previous), ownerCheck},
		{"activation naming a malformed previous issuer", "mdm.enrolment-issuer.activated", &actor, second, change(second, `,"previousIssuerId":"fixture"`), ownerCheck},
		{"saved by no one", "mdm.enrolment-issuer.saved", system, second, change(second, ""), ownerCheck},
		{"saved for another subject", "mdm.enrolment-issuer.saved", &actor, first, change(second, ""), ownerCheck},
		{"saved with another key", "mdm.enrolment-issuer.saved", &actor, second, change(second, `,"note":"fixture"`), ownerCheck},
		{"saved with an upper-case fingerprint", "mdm.enrolment-issuer.saved", &actor, second, strings.Replace(change(second, ""), fingerprint, strings.ToUpper(fingerprint), 1), ownerCheck},
		{"saved without a host", "mdm.enrolment-issuer.saved", &actor, second, strings.Replace(change(second, ""), `"urlHost":"`+host+`",`, "", 1), ownerCheck},
		{"saved with schema version 2", "mdm.enrolment-issuer.saved", &actor, second, strings.Replace(change(second, ""), `"schemaVersion":1`, `"schemaVersion":2`, 1), ownerCheck},
		{"identity issued", "mdm.enrolment.external-identity-issued", system, second, issued(second, ""), ""},
		{"identity issued by a person", "mdm.enrolment.external-identity-issued", &actor, second, issued(second, ""), issuedCheck},
		{"identity issued for another subject", "mdm.enrolment.external-identity-issued", system, first, issued(second, ""), issuedCheck},
		{"identity issued with another key", "mdm.enrolment.external-identity-issued", system, second, issued(second, `,"note":"fixture"`), issuedCheck},
		{"identity issued with a short digest", "mdm.enrolment.external-identity-issued", system, second, strings.Replace(issued(second, ""), fingerprint, fingerprint[:63], 1), issuedCheck},
		{"unknown issuer event", "mdm.enrolment-issuer.replaced", &actor, second, change(second, ""), "unknown"},
	} {
		err := exec(event, probe.kind, probe.actor, probe.subject, probe.data)
		switch probe.refusedBy {
		case "":
			wantCode(t, probe.name, err, "")
		case "unknown":
			wantCode(t, probe.name, err, "23514")
		default:
			requireReaderSetError(t, probe.name, err, "23514", probe.refusedBy, "")
		}
	}
}
