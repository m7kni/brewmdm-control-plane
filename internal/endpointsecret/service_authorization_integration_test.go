package endpointsecret

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A served sign-in starts with no elevated window (internal/oidc
// startWithoutElevation), so its Owner reads endpoint secret metadata but may
// write only after the in-place step-up.
func TestOIDCOwnerSessionReadsEndpointSecretMetadataButNeedsAStepUpToWrite(t *testing.T) {
	harness := startEndpointSecretSchema(t)
	ctx := context.Background()
	ownerID := uuid.New()
	endpointID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID); err != nil {
		t.Fatalf("seed OIDC endpoint-secret owner: %v", err)
	}
	identityID := testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), ownerID)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,'OIDC endpoint-secret target','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, endpointID, ownerID); err != nil {
		t.Fatalf("seed endpoint-secret target: %v", err)
	}

	tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin OIDC endpoint-secret session transaction: %v", err)
	}
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, ownerID, identityID, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("mint OIDC endpoint-secret session: %v", err)
	}
	// The serving sign-in moves the proof to the edge of the window in the
	// transaction that mints the session.
	if _, err := tx.Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1`, minted.Session.ID, authz.FreshnessWindow.Seconds()); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("start OIDC endpoint-secret session without elevation: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit OIDC endpoint-secret session: %v", err)
	}

	cipher, err := NewAESGCMCipher(
		syntheticDEKProvider{key: bytes.Repeat([]byte{0x65}, 32)},
		bytes.NewReader(bytes.Repeat([]byte{0x42}, 4096)),
	)
	if err != nil {
		t.Fatalf("create endpoint-secret cipher: %v", err)
	}
	service, err := NewService(harness.ApplicationPool(), cipher, PostgresSessionAuthorizer{})
	if err != nil {
		t.Fatalf("create endpoint-secret service: %v", err)
	}
	if listed, err := service.List(ctx, minted.Session); err != nil || len(listed) != 0 {
		t.Fatalf("List(empty) with OIDC session = %#v, %v", listed, err)
	}
	input := SetInput{
		DisplayName:             "OIDC-managed endpoint credential",
		EnvironmentVariableName: "BREWMDM_OIDC_ENDPOINT_SECRET",
		Value:                   "oidc-current-session-secret",
		Targets:                 Target{EndpointIDs: []string{endpointID.String()}},
	}
	for _, write := range []struct {
		name string
		call func(context.Context) error
	}{
		{"Set", func(ctx context.Context) error {
			_, err := service.Set(ctx, minted.Session, input)
			return err
		}},
		{"Rotate", func(ctx context.Context) error {
			_, err := service.Rotate(ctx, minted.Session, uuid.NewString(), "synthetic-rotation")
			return err
		}},
		{"Delete", func(ctx context.Context) error {
			return service.Delete(ctx, minted.Session, uuid.NewString())
		}},
	} {
		signal := auth.WithStepUpSignal(ctx)
		if err := write.call(signal); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s() before a step-up = %v; want forbidden", write.name, err)
		}
		if !auth.StepUpRequired(signal) {
			t.Fatalf("%s() refusal was not marked step-up-required", write.name)
		}
	}
	if listed, err := service.List(ctx, minted.Session); err != nil || len(listed) != 0 {
		t.Fatalf("List() after refused OIDC writes = %#v, %v", listed, err)
	}

	// auth.RecordIdentityProviderStepUpTx moves only this proof.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() WHERE id = $1`, minted.Session.ID); err != nil {
		t.Fatalf("record the step-up: %v", err)
	}
	if _, err := service.Set(ctx, minted.Session, input); err != nil {
		t.Fatalf("Set() after a step-up = %v", err)
	}
	if listed, err := service.List(ctx, minted.Session); err != nil || len(listed) != 1 {
		t.Fatalf("List() after the stepped-up write = %#v, %v", listed, err)
	}
}
