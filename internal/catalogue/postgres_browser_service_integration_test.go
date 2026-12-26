package catalogue

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestPostgresBrowserServiceAuthorizesAndProjectsObservedAndPolicyCatalogue(t *testing.T) {
	t.Parallel()
	harness := startCatalogueSchema(t)
	ctx := context.Background()
	service, err := newPostgresBrowserService(harness.ApplicationPool(), BrowserServiceLimits{PageItems: catalogueprotocol.CatalogueV1PageSizeMaximum}, testCatalogueEnricher{})
	if err != nil {
		t.Fatal(err)
	}
	owner := seedCatalogueSession(ctx, t, harness, "owner")
	seedBrowserCatalogueActiveBaseline(ctx, t, harness, owner.UserID)
	seedBrowserCatalogueInventory(ctx, t, harness, owner.UserID)
	want := []string{
		"cask:homebrew/cask/observed-cask",
		"formula:homebrew/core/duplicate",
		"formula:homebrew/core/forbidden-only",
		"formula:homebrew/core/git",
		"formula:homebrew/core/observed-formula",
		"formula:homebrew/core/policy-only",
		"formula:homebrew/core/prohibited-only",
		"formula:homebrew/core/required-only",
	}
	for _, role := range []string{"owner", "admin", "auditor"} {
		t.Run(role, func(t *testing.T) {
			session := owner
			if role != "owner" {
				session = seedCatalogueSession(ctx, t, harness, role)
			}
			page, err := service.Catalogue(ctx, session, BrowserCatalogueListQuery{Sort: BrowserCatalogueSortIdentity})
			if err != nil || !reflect.DeepEqual(catalogueEntryKeys(page.Items), want) || page.NextCursor != nil {
				t.Fatalf("Catalogue() page=%#v err=%v, want observed inventory and active-policy terms %#v", page, err, want)
			}
			entries := catalogueEntriesByIdentity(page.Items)
			if entry := entries["homebrew/core/git"]; entry.DisplayName != "Git" || entry.GlobalPopularity == nil || entry.GlobalPopularity.Installs30Days != 123 {
				t.Fatalf("Catalogue() enriched entry = %#v", entry)
			}
			for _, identity := range []string{"homebrew/core/forbidden-only", "homebrew/core/prohibited-only"} {
				entry := entries[identity]
				if entry.SelfInstallable || entry.SelfInstallUnavailableReason == nil || *entry.SelfInstallUnavailableReason != policyBlockedSelfInstallUnavailableReason {
					t.Fatalf("Catalogue() entry %q = %#v, want policy-blocked self-install disposition", identity, entry)
				}
			}
			requests, err := service.ListRequests(ctx, session, BrowserRequestListQuery{})
			if err != nil || len(requests.Items) != 0 || requests.NextCursor != nil {
				t.Fatalf("ListRequests() page=%#v err=%v", requests, err)
			}
		})
	}
	operator := seedCatalogueSession(ctx, t, harness, "operator")
	if _, err := service.Catalogue(ctx, operator, BrowserCatalogueListQuery{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator Catalogue() = %v, want forbidden", err)
	}
}

type testCatalogueEnricher struct{}

func (testCatalogueEnricher) enrich(_ context.Context, entries []Entry) []Entry {
	result := append([]Entry(nil), entries...)
	for index := range result {
		if result[index].Kind == "formula" {
			if result[index].Identity == "homebrew/core/git" {
				result[index].DisplayName = "Git"
			}
			result[index].GlobalPopularity = &GlobalPopularity{Metric: GlobalPopularityFormulaInstallOnRequest, WindowDays: 30, Installs30Days: 123}
		}
	}
	return result
}

func catalogueEntryKeys(entries []Entry) []string {
	keys := make([]string, 0, len(entries))
	for _, entry := range entries {
		keys = append(keys, entry.Kind+":"+entry.Identity)
	}
	return keys
}

func catalogueEntriesByIdentity(entries []Entry) map[string]Entry {
	result := make(map[string]Entry, len(entries))
	for _, entry := range entries {
		result[entry.Identity] = entry
	}
	return result
}

func seedBrowserCatalogueInventory(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) {
	t.Helper()
	for _, fixture := range []struct {
		status   string
		packages []struct{ kind, tap, token string }
	}{
		{status: "active", packages: []struct{ kind, tap, token string }{{"formula", "homebrew/core", "observed-formula"}, {"formula", "homebrew/core", "duplicate"}}},
		{status: "active", packages: []struct{ kind, tap, token string }{{"cask", "homebrew/cask", "observed-cask"}, {"formula", "homebrew/core", "duplicate"}}},
		{status: "revoked", packages: []struct{ kind, tap, token string }{{"formula", "homebrew/core", "revoked-only"}}},
	} {
		deviceID, observationID := uuid.NewString(), uuid.NewString()
		digest := sha256.Sum256([]byte("browser-catalogue-evidence-" + deviceID))
		if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix)
VALUES ($1, $2, 'test', $3, clock_timestamp(), $4, 'macos', '/opt/homebrew')`, deviceID, "browser catalogue "+fixture.status+" "+deviceID, fixture.status, ownerID); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at)
VALUES ($1, $2, 'gzip', 1, clock_timestamp())`, deviceID, digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome)
VALUES ($1, $2, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp(), 'test', 'test', $3, $4, true, 'baseline')`, deviceID, observationID, "browser catalogue "+deviceID, digest[:]); err != nil {
			t.Fatal(err)
		}
		for _, pkg := range fixture.packages {
			if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts)
VALUES ($1, $2, $3, $4, $5, clock_timestamp(), '{}'::jsonb)`, deviceID, pkg.kind, pkg.tap, pkg.token, observationID); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func seedBrowserCatalogueActiveBaseline(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) {
	t.Helper()
	forbidden := []protocol.EffectivePolicyBundleV2PackageReference{{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/forbidden-only"}}
	seedCatalogueActiveBaselinePayload(ctx, t, harness, ownerID, protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae: protocol.EffectivePolicySectionV2{
			Admission:  protocol.EffectivePolicyAdmissionV2Allowlist,
			Allowed:    []string{"homebrew/core/git", "homebrew/core/policy-only", "homebrew/core/required-only"},
			Required:   []string{"homebrew/core/required-only"},
			Prohibited: []string{"homebrew/core/prohibited-only"},
		},
		Casks:             protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
		ForbiddenPackages: &forbidden,
	})
}

func TestPostgresBrowserServiceCreatesApprovesAndReplaysOnlyDraftProposal(t *testing.T) {
	t.Parallel()
	harness := startCatalogueSchema(t)
	ctx := context.Background()
	owner := seedCatalogueSession(ctx, t, harness, "owner")
	admin := seedCatalogueSession(ctx, t, harness, "admin")
	seedCatalogueActiveBaseline(ctx, t, harness, owner.UserID)
	service, err := newPostgresBrowserService(harness.ApplicationPool(), BrowserServiceLimits{PageItems: catalogueprotocol.CatalogueV1PageSizeMaximum}, testCatalogueEnricher{})
	if err != nil {
		t.Fatal(err)
	}
	created, err := service.CreateRequest(ctx, admin, catalogueMutationForTest("create", "", "formula", "homebrew/core/ripgrep", "needed for incident response", "create-key"))
	if err != nil {
		t.Fatalf("CreateRequest() error = %v", err)
	}
	if created.Creator.Kind != "console-user" || created.Creator.UserID == nil || *created.Creator.UserID != admin.UserID || created.Creator.DeviceID != nil || created.Creator.LocalUID != nil {
		t.Fatalf("created request fabricated device-local identity: %#v", created.Creator)
	}
	listed, err := service.ListRequests(ctx, owner, BrowserRequestListQuery{})
	if err != nil || len(listed.Items) != 1 || listed.Items[0].GlobalPopularity == nil || listed.Items[0].GlobalPopularity.Installs30Days != 123 {
		t.Fatalf("ListRequests() enrichment = %#v, %v", listed, err)
	}
	approved, err := service.ApproveRequest(ctx, owner, catalogueMutationForTest("approve", created.ID, "", "", "", "approve-key"))
	if err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}
	if approved.State != RequestApproved || approved.ProposedPolicyRevisionID == nil || approved.StateChangedByUserID == nil || *approved.StateChangedByUserID != owner.UserID {
		t.Fatalf("approved request = %#v", approved)
	}
	replayed, err := service.ApproveRequest(ctx, owner, catalogueMutationForTest("approve", created.ID, "", "", "", "approve-key"))
	if err != nil || !reflect.DeepEqual(replayed, approved) {
		t.Fatalf("ApproveRequest() replay=%#v err=%v, want exact %#v", replayed, err, approved)
	}
	if _, err := service.ApproveRequest(ctx, owner, catalogueMutationForTest("approve", created.ID, "", "", "", "different-key")); !errors.Is(err, ErrTerminalRequest) {
		t.Fatalf("second decision = %v, want terminal", err)
	}
	changed := catalogueMutationForTest("approve", created.ID, "", "", "", "approve-key")
	changed.RequestFingerprint = append([]byte(nil), changed.RequestFingerprint...)
	changed.RequestFingerprint[0] ^= 0xff
	if _, err := service.ApproveRequest(ctx, owner, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("idempotency mutation conflict = %v, want conflict", err)
	}
	var proposals, baselines, operations, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
  (SELECT count(*) FROM catalogue_request_policy_proposals),
  (SELECT count(*) FROM policy_baselines),
  (SELECT count(*) FROM operations),
  (SELECT count(*) FROM catalogue_request_mutation_receipts)`).Scan(&proposals, &baselines, &operations, &receipts); err != nil {
		t.Fatal(err)
	}
	if proposals != 1 || baselines != 1 || operations != 0 || receipts != 2 {
		t.Fatalf("approval side effects proposal=%d baseline=%d operations=%d receipts=%d; want draft-only 1/1/0/2", proposals, baselines, operations, receipts)
	}
}

func TestPostgresBrowserServiceWithdrawRequiresSameConsoleCreator(t *testing.T) {
	t.Parallel()
	harness := startCatalogueSchema(t)
	ctx := context.Background()
	first := seedCatalogueSession(ctx, t, harness, "admin")
	second := seedCatalogueSession(ctx, t, harness, "admin")
	service, err := newPostgresBrowserService(harness.ApplicationPool(), BrowserServiceLimits{PageItems: catalogueprotocol.CatalogueV1PageSizeMaximum}, nil)
	if err != nil {
		t.Fatal(err)
	}
	created, err := service.CreateRequest(ctx, first, catalogueMutationForTest("create", "", "formula", "homebrew/core/fd", "faster search", "create-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.WithdrawRequest(ctx, second, catalogueMutationForTest("withdraw", created.ID, "", "", "", "withdraw-other")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("other console user WithdrawRequest() = %v, want forbidden", err)
	}
	withdrawn, err := service.WithdrawRequest(ctx, first, catalogueMutationForTest("withdraw", created.ID, "", "", "", "withdraw-own"))
	if err != nil || withdrawn.State != RequestWithdrawn {
		t.Fatalf("owner WithdrawRequest() request=%#v err=%v", withdrawn, err)
	}
	rejectedSource, err := service.CreateRequest(ctx, first, catalogueMutationForTest("create", "", "formula", "homebrew/core/tree", "need a directory tree", "create-reject"))
	if err != nil {
		t.Fatal(err)
	}
	reject := catalogueMutationForTest("reject", rejectedSource.ID, "", "", "", "reject-key")
	reject.RejectionReason = "Not needed for the approved workflow."
	rejected, err := service.RejectRequest(ctx, second, reject)
	if err != nil || rejected.State != RequestRejected || rejected.RejectionReason == nil || *rejected.RejectionReason != reject.RejectionReason {
		t.Fatalf("RejectRequest() request=%#v err=%v", rejected, err)
	}
}

func TestPostgresBrowserServiceListsRequestsServerSideWithQueryBoundCursor(t *testing.T) {
	t.Parallel()
	harness := startCatalogueSchema(t)
	ctx := context.Background()
	first := seedCatalogueSession(ctx, t, harness, "admin")
	second := seedCatalogueSession(ctx, t, harness, "admin")
	service, err := newPostgresBrowserService(harness.ApplicationPool(), BrowserServiceLimits{PageItems: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		session             auth.Session
		kind, identity, key string
	}{
		{first, "formula", "homebrew/core/zeta", "zeta"},
		{first, "cask", "homebrew/cask/alpha", "alpha"},
		{second, "formula", "homebrew/core/beta", "beta"},
	} {
		if _, err := service.CreateRequest(ctx, fixture.session, catalogueMutationForTest("create", "", fixture.kind, fixture.identity, "needed", fixture.key)); err != nil {
			t.Fatalf("CreateRequest(%s) error = %v", fixture.identity, err)
		}
	}
	page, err := service.ListRequests(ctx, first, BrowserRequestListQuery{Search: first.UserID, Sort: BrowserRequestSortIdentity})
	if err != nil || len(page.Items) != 1 || page.Items[0].Identity != "homebrew/cask/alpha" || page.NextCursor == nil {
		t.Fatalf("creator search first page = %#v, %v", page, err)
	}
	next, err := service.ListRequests(ctx, first, BrowserRequestListQuery{Search: first.UserID, Sort: BrowserRequestSortIdentity, Cursor: *page.NextCursor})
	if err != nil || len(next.Items) != 1 || next.Items[0].Identity != "homebrew/core/zeta" || next.NextCursor != nil {
		t.Fatalf("creator search second page = %#v, %v", next, err)
	}
	if _, err := service.ListRequests(ctx, first, BrowserRequestListQuery{Search: second.UserID, Sort: BrowserRequestSortIdentity, Cursor: *page.NextCursor}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("query-mismatched cursor error = %v, want invalid request", err)
	}
	casks, err := service.ListRequests(ctx, first, BrowserRequestListQuery{Kind: "cask"})
	if err != nil || len(casks.Items) != 1 || casks.Items[0].Identity != "homebrew/cask/alpha" {
		t.Fatalf("cask filter = %#v, %v", casks, err)
	}
	withdrawn, err := service.CreateRequest(ctx, first, catalogueMutationForTest("create", "", "formula", "homebrew/core/state-filter", "needed", "state-filter"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.WithdrawRequest(ctx, first, catalogueMutationForTest("withdraw", withdrawn.ID, "", "", "", "state-filter-withdraw")); err != nil {
		t.Fatal(err)
	}
	stateFiltered, err := service.ListRequests(ctx, first, BrowserRequestListQuery{State: RequestWithdrawn})
	if err != nil || len(stateFiltered.Items) != 1 || stateFiltered.Items[0].ID != withdrawn.ID {
		t.Fatalf("state filter = %#v, %v", stateFiltered, err)
	}
}

func catalogueMutationForTest(action, requestID, kind, identity, justification, key string) BrowserRequestMutation {
	fingerprintInput := action + "\x00" + requestID + "\x00" + kind + "\x00" + identity + "\x00" + justification
	idempotency := sha256.Sum256([]byte("catalogue-test-idempotency\x00" + key))
	fingerprint := sha256.Sum256([]byte("catalogue-test-fingerprint\x00" + fingerprintInput))
	return BrowserRequestMutation{RequestID: requestID, Kind: kind, Identity: identity, Justification: justification, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]}
}

func startCatalogueSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedCatalogueSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	token := sha256.Sum256([]byte("catalogue-session-" + sessionID))
	csrf := sha256.Sum256([]byte("catalogue-csrf-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedCatalogueActiveBaseline(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) {
	t.Helper()
	seedCatalogueActiveBaselinePayload(ctx, t, harness, ownerID, protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git"}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}})
}

func seedCatalogueActiveBaselinePayload(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, payload protocol.EffectivePolicyPayloadV2) {
	t.Helper()
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	rootDigest := sha256.Sum256(publicKey)
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO policy_signing_roots (epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at)
VALUES (1, $1, $2, $3, 1, $4, $5, $6, 'active', clock_timestamp())`, instanceID, publicKey, rootDigest[:], make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest)
VALUES ($1, 1, $2, clock_timestamp(), 1, $3, $4)`, uuid.NewString(), ownerID, canonical, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision=1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
}
