package policy

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// startCompletePolicySchema returns a harness holding every db/schema fragment,
// built without the migration ledger, on its own clone of the binary's
// template, with the test public origin bound.
func startCompletePolicySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name()) // #nosec G304 -- committed schema fragment names.
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	if _, err := harness.MigrationPool().Exec(context.Background(), `UPDATE brewmdm_instance_identity SET public_origin = 'https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	return harness
}

func seedApplyToken(ctx context.Context, t *testing.T, harness *testdb.Harness, minter string, gated bool, scope string) string {
	t.Helper()
	id := uuid.NewString()
	digest := sha256.Sum256([]byte("apply-token-" + id))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at,apply_mint_gated) VALUES($1,'apply',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour',$4)`, id, digest[:], minter, gated); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,$2)`, id, scope); err != nil {
		t.Fatal(err)
	}
	return id
}

func fleetApplyActivation(t *testing.T, tokenID, minter, label string) FleetApplyActivation {
	t.Helper()
	idempotency, fingerprint := sha256.Sum256([]byte("apply-idempotency-"+label)), sha256.Sum256([]byte("apply-fingerprint-"+label))
	return FleetApplyActivation{TokenID: tokenID, MinterUserID: minter, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:], Input: testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist)}
}

// The publish half is transaction-scoped, and its single apply entry point
// accepts only a live, gated apply token minted by an Owner or Admin with a live provider identity.
func TestPublishForFleetApplyTxIsTransactionScopedAndTokenAuthorized(t *testing.T) {
	t.Parallel()
	harness := startCompletePolicySchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", false, true)
	token := seedApplyToken(ctx, t, harness, owner.userID, true, "fleet-config:apply")
	count := func() (baselines, roots int) {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_baselines),(SELECT count(*) FROM policy_signing_roots)`).Scan(&baselines, &roots); err != nil {
			t.Fatal(err)
		}
		return baselines, roots
	}
	publish := func(activation FleetApplyActivation) (ActivationReceipt, int, error) {
		t.Helper()
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		receipt, err := service.PublishForFleetApplyTx(ctx, tx, activation)
		var inside int
		if err == nil {
			if scanErr := tx.QueryRow(ctx, `SELECT count(*) FROM policy_baselines`).Scan(&inside); scanErr != nil {
				t.Fatal(scanErr)
			}
		}
		return receipt, inside, err
	}
	// The minter's own browser session is stale, so the console path refuses;
	// the apply entry needs no session, only the token and its live issuer.
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "stale-console", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); !errors.Is(err, ErrActivationForbidden) {
		t.Fatalf("stale console activation = %v, want forbidden", err)
	}
	receipt, inside, err := publish(fleetApplyActivation(t, token, owner.userID, "ok"))
	if err != nil || receipt.Status != ActivationStatusActivated || receipt.Revision != 1 || receipt.ActivatedByOwnerUserID != owner.userID || inside != 1 {
		t.Fatalf("publish receipt=%+v inside=%d err=%v", receipt, inside, err)
	}
	if baselines, roots := count(); baselines != 0 || roots != 0 {
		t.Fatalf("publish half committed on its own: baselines=%d roots=%d", baselines, roots)
	}
	other := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	unsigned := seedPolicyOwner(ctx, t, harness, "owner", "general", true, false)
	admin := seedPolicyOwner(ctx, t, harness, "admin", "general", true, true)
	adminToken := seedApplyToken(ctx, t, harness, admin.userID, true, "fleet-config:apply")
	if got, rows, err := publish(fleetApplyActivation(t, adminToken, admin.userID, "admin")); err != nil || got.Status != ActivationStatusActivated || got.ActivatedByOwnerUserID != admin.userID || rows != 1 {
		t.Fatalf("Admin publication = %#v, rows=%d, err=%v", got, rows, err)
	}
	operator := seedPolicyOwner(ctx, t, harness, "operator", "general", true, true)
	revoked := seedApplyToken(ctx, t, harness, owner.userID, true, "fleet-config:apply")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=created_by_user_id WHERE id=$1`, revoked); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name          string
		token, minter string
	}{
		{"token minted before the gate", seedApplyToken(ctx, t, harness, owner.userID, false, "fleet-config:apply"), owner.userID},
		{"token without apply scope", seedApplyToken(ctx, t, harness, owner.userID, true, "fleet-config:plan"), owner.userID},
		{"revoked token", revoked, owner.userID},
		{"token minted by another user", token, other.userID},
		{"minter with no provider identity", seedApplyToken(ctx, t, harness, unsigned.userID, true, "fleet-config:apply"), unsigned.userID},
		{"minter not an administrator", seedApplyToken(ctx, t, harness, operator.userID, true, "fleet-config:apply"), operator.userID},
		{"unknown token", uuid.NewString(), owner.userID},
	} {
		if _, _, err := publish(fleetApplyActivation(t, test.token, test.minter, test.name)); !errors.Is(err, ErrActivationForbidden) {
			t.Errorf("%s: err=%v, want forbidden", test.name, err)
		}
	}
	if baselines, roots := count(); baselines != 0 || roots != 0 {
		t.Fatalf("refused publications left state: baselines=%d roots=%d", baselines, roots)
	}
}

// Only the apply engine reaches the publish half from outside this package;
// the browser handlers keep the fresh-session authority half.
func TestPublishForFleetApplyTxHasOneCaller(t *testing.T) {
	root, err := os.OpenRoot("../..")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	source := root.FS()
	callers := []string{}
	err = fs.WalkDir(source, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "web", "codex", "backlog", "docs", "dist":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := fs.ReadFile(source, path)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), "PublishForFleetApplyTx") {
			callers = append(callers, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(callers, ",") != "internal/fleetconfig/apply.go,internal/policy/fleet_apply.go" {
		t.Fatalf("PublishForFleetApplyTx referenced from %v", callers)
	}
}
