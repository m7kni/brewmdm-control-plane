package policyread

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestPolicyReadProjectsCurrentAndRevisionHistoryForEveryRole(t *testing.T) {
	ctx := context.Background()
	harness := startPolicyReadSchema(t)
	seedPolicyReadRoot(ctx, t, harness)
	owner := seedPolicyReadSession(ctx, t, harness, "owner", "general", "active", false)
	seedPolicyReadBaseline(ctx, t, harness, owner.UserID, 1, protocol.EffectivePolicyAdmissionV2Open)
	seedPolicyReadBaseline(ctx, t, harness, owner.UserID, 2, protocol.EffectivePolicyAdmissionV2Allowlist)
	seedPolicyReadBaseline(ctx, t, harness, owner.UserID, 3, protocol.EffectivePolicyAdmissionV2Open)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision = 3 WHERE singleton`); err != nil {
		t.Fatalf("set current policy revision: %v", err)
	}
	service := NewService(harness.ApplicationPool(), 2, 4096)

	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			session := owner
			if role != "owner" {
				session = seedPolicyReadSession(ctx, t, harness, role, "general", "active", false)
			}
			current, err := service.Current(ctx, session)
			if err != nil {
				t.Fatalf("Current(): %v", err)
			}
			if current.Policy.ID == nil || current.Policy.Revision != 3 || current.Policy.ActivatedAt == nil || current.Policy.ActivatedByOwnerUserID == nil || *current.Policy.ActivatedByOwnerUserID != owner.UserID || current.Policy.Formulae.Admission != "open" || current.Policy.Formulae.Allowed == nil || current.Policy.Casks.Required == nil {
				t.Fatalf("Current() = %#v", current)
			}

			first, err := service.ListRevisions(ctx, session, "")
			if err != nil {
				t.Fatalf("ListRevisions() first page: %v", err)
			}
			if len(first.Items) != 2 || first.NextCursor == nil || first.Items[0].Revision != 3 || first.Items[1].Revision != 2 || first.Items[1].Formulae.Admission != "allowlist" {
				t.Fatalf("first revision page = %#v", first)
			}
			if first.Items[0].ComparedToRevision != 2 || first.Items[0].Changes.Formulae.Admission == nil || first.Items[0].Changes.Formulae.Admission.From != "allowlist" || first.Items[0].Changes.Formulae.Admission.To != "open" || len(first.Items[0].Changes.Formulae.Allowed.Removed) != 1 || first.Items[0].Changes.Formulae.Allowed.Removed[0] != "homebrew/core/git" {
				t.Fatalf("revision 3 server diff = %#v", first.Items[0])
			}
			if first.Items[1].ComparedToRevision != 1 || first.Items[1].Changes.Formulae.Admission == nil || first.Items[1].Changes.Formulae.Admission.From != "open" || first.Items[1].Changes.Formulae.Admission.To != "allowlist" || len(first.Items[1].Changes.Formulae.Allowed.Added) != 1 || first.Items[1].Changes.Formulae.Allowed.Added[0] != "homebrew/core/git" {
				t.Fatalf("revision 2 server diff = %#v", first.Items[1])
			}
			second, err := service.ListRevisions(ctx, session, *first.NextCursor)
			if err != nil {
				t.Fatalf("ListRevisions() second page: %v", err)
			}
			if len(second.Items) != 1 || second.NextCursor != nil || second.Items[0].Revision != 1 || second.Items[0].ComparedToRevision != 0 || second.Items[0].Changes.Formulae.Admission != nil || len(second.Items[0].Changes.Formulae.Allowed.Added) != 0 {
				t.Fatalf("second revision page = %#v", second)
			}
		})
	}
}

func TestPolicyReadAuthorizationAndProjectionShareOneSnapshot(t *testing.T) {
	ctx := context.Background()
	harness := startPolicyReadSchema(t)
	seedPolicyReadRoot(ctx, t, harness)
	owner := seedPolicyReadSession(ctx, t, harness, "owner", "general", "active", false)
	seedPolicyReadBaseline(ctx, t, harness, owner.UserID, 1, protocol.EffectivePolicyAdmissionV2Open)
	seedPolicyReadBaseline(ctx, t, harness, owner.UserID, 2, protocol.EffectivePolicyAdmissionV2Allowlist)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision = 1 WHERE singleton`); err != nil {
		t.Fatalf("set initial policy revision: %v", err)
	}
	service := NewService(harness.ApplicationPool(), 2, 4096)

	err := service.withAuthorized(ctx, owner, func(queries *policydb.Queries) error {
		writer, beginErr := harness.AdminPool().Begin(ctx)
		if beginErr != nil {
			return beginErr
		}
		defer func() { _ = writer.Rollback(ctx) }()
		updated, updateErr := writer.Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, owner.ID)
		if updateErr != nil {
			return updateErr
		}
		if updated.RowsAffected() != 1 {
			return errors.New("concurrent writer did not revoke the authorized session")
		}
		if _, updateErr := writer.Exec(ctx, `UPDATE policy_state SET current_baseline_revision = 2 WHERE singleton`); updateErr != nil {
			return updateErr
		}
		if commitErr := writer.Commit(ctx); commitErr != nil {
			return commitErr
		}
		baseline, queryErr := queries.GetCurrentPolicyReadBaseline(ctx)
		if queryErr != nil {
			return queryErr
		}
		if baseline.Revision != 1 {
			return errors.New("policy projection observed data committed after session revocation")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPolicyReadReturnsOpenDefaultAndRejectsInvalidAuthority(t *testing.T) {
	ctx := context.Background()
	harness := startPolicyReadSchema(t)
	service := NewService(harness.ApplicationPool(), 2, 4096)
	owner := seedPolicyReadSession(ctx, t, harness, "owner", "general", "active", false)

	current, err := service.Current(ctx, owner)
	if err != nil {
		t.Fatalf("Current() default: %v", err)
	}
	if current.Policy.ID != nil || current.Policy.Revision != 0 || current.Policy.Formulae.Admission != "open" || current.Policy.Formulae.Allowed == nil || current.Policy.Casks.Prohibited == nil {
		t.Fatalf("default policy = %#v", current)
	}
	history, err := service.ListRevisions(ctx, owner, "")
	if err != nil || len(history.Items) != 0 || history.Items == nil || history.NextCursor != nil {
		t.Fatalf("default revision history = %#v, %v", history, err)
	}

	for _, session := range []auth.Session{
		seedPolicyReadSession(ctx, t, harness, "owner", "recovery", "active", false),
		seedPolicyReadSession(ctx, t, harness, "owner", "general", "disabled", false),
		seedPolicyReadSession(ctx, t, harness, "owner", "general", "active", true),
		{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: authz.GeneralSession},
	} {
		if _, err := service.Current(ctx, session); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Current() invalid authority = %v, want forbidden", err)
		}
	}
	if _, err := service.ListRevisions(ctx, owner, "%"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ListRevisions() malformed cursor = %v, want invalid input", err)
	}
}

func TestPolicyReadRejectsNoncanonicalCursors(t *testing.T) {
	for _, value := range []string{
		"%",
		base64URL(`{"revision":0}`),
		base64URL(`{"revision":1,"ignored":true}`),
		base64URL(`{"revision":9223372036854775808}`),
	} {
		if _, err := parseRevisionCursor(value); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("parseRevisionCursor(%q) = %v, want invalid input", value, err)
		}
	}
	value := encodeRevisionCursor(revisionCursor{Revision: 7})
	parsed, err := parseRevisionCursor(value)
	if err != nil || parsed.Revision != 7 {
		t.Fatalf("parseRevisionCursor canonical value = %#v, %v", parsed, err)
	}
}

func TestPolicyReadConsoleListBindsFiltersAndSortToItsCursor(t *testing.T) {
	ctx := context.Background()
	harness := startPolicyReadSchema(t)
	seedPolicyReadRoot(ctx, t, harness)
	owner := seedPolicyReadSession(ctx, t, harness, "owner", "general", "active", false)
	seedPolicyReadBaseline(ctx, t, harness, owner.UserID, 1, protocol.EffectivePolicyAdmissionV2Open)
	seedPolicyReadBaseline(ctx, t, harness, owner.UserID, 2, protocol.EffectivePolicyAdmissionV2Allowlist)
	seedPolicyReadBaseline(ctx, t, harness, owner.UserID, 3, protocol.EffectivePolicyAdmissionV2Open)
	service := NewService(harness.ApplicationPool(), 2, 4096)

	filtered, err := service.ListRevisionsForConsole(ctx, owner, RevisionQuery{FormulaeAdmission: "allowlist", Sort: "activatedAt", Direction: "asc"})
	if err != nil || len(filtered.Items) != 1 || filtered.Items[0].Revision != 2 || filtered.NextCursor != nil {
		t.Fatalf("filtered console revisions = %#v, %v", filtered, err)
	}
	searched, err := service.ListRevisionsForConsole(ctx, owner, RevisionQuery{Search: *filtered.Items[0].ID, Sort: "revision", Direction: "desc"})
	if err != nil || len(searched.Items) != 1 || searched.Items[0].Revision != 2 {
		t.Fatalf("searched console revisions = %#v, %v", searched, err)
	}
	first, err := service.ListRevisionsForConsole(ctx, owner, RevisionQuery{Sort: "revision", Direction: "asc"})
	if err != nil || len(first.Items) != 2 || first.Items[0].Revision != 1 || first.NextCursor == nil {
		t.Fatalf("ascending console revision page = %#v, %v", first, err)
	}
	second, err := service.ListRevisionsForConsole(ctx, owner, RevisionQuery{Cursor: *first.NextCursor, Sort: "revision", Direction: "asc"})
	if err != nil || len(second.Items) != 1 || second.Items[0].Revision != 3 || second.Items[0].ComparedToRevision != 2 {
		t.Fatalf("cursor console revision page = %#v, %v", second, err)
	}
	if _, err := service.ListRevisionsForConsole(ctx, owner, RevisionQuery{Cursor: *first.NextCursor, FormulaeAdmission: "open", Sort: "revision", Direction: "asc"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("mismatched cursor filter error = %v, want invalid input", err)
	}
	detail, err := service.GetRevision(ctx, owner, 2)
	if err != nil || detail.Revision != 2 || detail.ComparedToRevision != 1 || detail.Changes.Formulae.Admission == nil {
		t.Fatalf("GetRevision() = %#v, %v", detail, err)
	}
	if _, err := service.GetRevision(ctx, owner, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing console revision error = %v, want not found", err)
	}
}

func TestPageConsoleRevisionsShrinksToTheResponseBudget(t *testing.T) {
	thirdAt := time.Date(2026, time.January, 3, 0, 0, 0, 0, time.UTC)
	secondAt := time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC)
	items := []PolicyRevision{
		{Policy: Policy{Revision: 3, ActivatedAt: &thirdAt, Formulae: PolicySection{Admission: "open", Allowed: []string{"homebrew/core/" + strings.Repeat("a", 96)}, Required: []string{}, Prohibited: []string{}}, Casks: PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}}},
		{Policy: Policy{Revision: 2, ActivatedAt: &secondAt, Formulae: PolicySection{Admission: "open", Allowed: []string{"homebrew/core/" + strings.Repeat("b", 96)}, Required: []string{}, Prohibited: []string{}}, Casks: PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}}},
	}
	query := RevisionQuery{Sort: "revision", Direction: "desc"}
	one, err := pageConsoleRevisions(items, query, 1, uint64(math.MaxInt64-1))
	if err != nil {
		t.Fatal(err)
	}
	oneEncoded, err := json.Marshal(one)
	if err != nil {
		t.Fatal(err)
	}
	page, err := pageConsoleRevisions(items, query, 2, uint64(len(oneEncoded)+1))
	if err != nil || len(page.Items) != 1 || page.Items[0].Revision != 3 || page.NextCursor == nil {
		t.Fatalf("response-bounded page = %#v, %v", page, err)
	}
	if encoded, marshalErr := json.Marshal(page); marshalErr != nil || uint64(len(encoded)+1) > uint64(len(oneEncoded)+1) {
		t.Fatalf("bounded encoding bytes=%d budget=%d err=%v", len(encoded)+1, len(oneEncoded)+1, marshalErr)
	}
}

func startPolicyReadSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load policy-read schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedPolicyReadSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role, scope, state string, revoked bool) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,$3) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role, state); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	token := sha256.Sum256([]byte("policy-read-session-" + sessionID))
	revokedAt := any(nil)
	if revoked {
		revokedAt = time.Now().UTC()
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at)
		VALUES ($1, $2, $3, $4, $5, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz, $6)`,
		sessionID, userID, scope, token[:], append([]byte("csrf"), token[:28]...), revokedAt); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	if scope == "general" {
		testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.SessionScope(scope)}
}

func seedPolicyReadRoot(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatalf("read instance ID: %v", err)
	}
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	fingerprint := sha256.Sum256(publicKey)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO policy_signing_roots (epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at)
		VALUES (1, $1, $2, $3, 1, $4, $5, $6, 'active', clock_timestamp())`,
		instanceID, publicKey, fingerprint[:], make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatalf("seed policy signing root: %v", err)
	}
}

func seedPolicyReadBaseline(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, revision int64, admission protocol.EffectivePolicyAdmissionV2) {
	t.Helper()
	payload := protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae:       protocol.EffectivePolicySectionV2{Admission: admission},
		Casks:          protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	}
	if admission == protocol.EffectivePolicyAdmissionV2Allowlist {
		payload.Formulae.Allowed = []string{"homebrew/core/git"}
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatalf("canonicalize policy payload: %v", err)
	}
	digest := sha256.Sum256(canonical)
	activatedAt := time.Date(2026, time.August, int(revision), 10, 0, 0, 0, time.UTC)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest)
		VALUES ($1, $2, $3, $4, 1, $5, $6)`,
		uuid.NewString(), revision, ownerID, activatedAt, canonical, digest[:]); err != nil {
		t.Fatalf("seed policy baseline: %v", err)
	}
}

func base64URL(value string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(value))
}
