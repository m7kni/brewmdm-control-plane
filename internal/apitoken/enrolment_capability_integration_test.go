package apitoken_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func enrolmentInput(scopes ...apitoken.Scope) apitoken.MintInput {
	return apitoken.MintInput{Name: "enrol-" + uuid.NewString(), Scopes: scopes, ExpiresAt: time.Now().UTC().Add(time.Hour)}
}

// Only a person with fresh proof and authority to issue a profile can delegate it.
func TestEnrolmentProfileCapabilityRequiresConfirmedAdministrator(t *testing.T) {
	t.Parallel()
	c := startOIDCCustody(t)
	ctx := context.Background()
	service := newAdmissionService(t, c.pool, 1000)
	pair := []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles}
	local := seedAdmissionOwner(ctx, t, c.pool)

	minted, err := service.Mint(ctx, local, enrolmentInput(pair...))
	if err != nil || len(minted.Token.Scopes) != 2 {
		t.Fatalf("fresh Owner mint = %v %v", minted.Token.Scopes, err)
	}
	if c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='mint' AND subject_token_id=$1 AND actor_user_id=$2 AND scopes @> ARRAY['agent:enrolment-profiles']`, minted.Token.ID, local.UserID) != 1 {
		t.Error("the mint audit event does not record the capability")
	}
	// Off unless asked for.
	plain, err := service.Mint(ctx, local, enrolmentInput(apitoken.AgentOperations))
	if err != nil || slices.Contains(plain.Token.Scopes, apitoken.AgentEnrolmentProfiles) || c.count(`SELECT count(*) FROM api_token_scopes WHERE token_id=$1 AND scope<>'agent:operations'`, plain.Token.ID) != 0 {
		t.Fatalf("plain agent credential = %v %v", plain.Token.Scopes, err)
	}
	before := c.count(`SELECT count(*) FROM api_tokens`)

	for name, scopes := range map[string][]apitoken.Scope{
		"alone":                   {apitoken.AgentEnrolmentProfiles},
		"with fleet apply":        {apitoken.FleetConfigApply, apitoken.AgentEnrolmentProfiles},
		"with fleet apply and op": {apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles, apitoken.FleetConfigApply},
		"with a read scope":       {apitoken.FleetRead, apitoken.AgentEnrolmentProfiles},
		"twice":                   {apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles, apitoken.AgentEnrolmentProfiles},
	} {
		if _, err := service.Mint(ctx, local, enrolmentInput(scopes...)); !errors.Is(err, apitoken.ErrInvalidInput) {
			t.Errorf("mint %s = %v, want ErrInvalidInput", name, err)
		}
	}

	for name, statement := range map[string]string{
		"stale":            `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE user_id=$1`,
		"operator":         `UPDATE access_assignments SET role='operator' WHERE user_id=$1`,
		"recovery session": `UPDATE sessions SET scope='recovery',oidc_identity_id=NULL WHERE user_id=$1`,
	} {
		session := seedAdmissionOwner(ctx, t, c.pool)
		c.exec(statement, session.UserID)
		signal := auth.WithStepUpSignal(ctx)
		if _, err := service.Mint(signal, session, enrolmentInput(pair...)); !errors.Is(err, apitoken.ErrForbidden) {
			t.Errorf("%s mint = %v, want ErrForbidden", name, err)
		}
		if marked := auth.StepUpRequired(signal); marked != (name == "stale") {
			t.Errorf("%s mint step-up marked=%t", name, marked)
		}
	}
	// A credential never mints one, even one that carries the capability.
	admitted, err := service.AdmitGrantedAgent(ctx, minted.Secret, "POST /api/v1/mdm/enrolment-profiles", apitoken.AgentEnrolmentProfiles)
	if err != nil {
		t.Fatal(err)
	}
	bearer := auth.Session{UserID: admitted.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: authz.IdentityManage}}
	if _, err := service.Mint(ctx, bearer, enrolmentInput(pair...)); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("mint by a bearer = %v", err)
	}
	if _, err := service.Mint(auth.WithAdmittedAgent(ctx, bearer), local, enrolmentInput(pair...)); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("delegated mint with issuer's session = %v", err)
	}
	if after := c.count(`SELECT count(*) FROM api_tokens`); after != before {
		t.Errorf("refused mints left %d rows", after-before)
	}

	// Both administrative roles require confirmation.
	sso := c.minter(authz.Owner, 0)
	if _, err := service.Mint(ctx, sso.session, enrolmentInput(pair...)); err != nil {
		t.Errorf("OIDC Owner mint = %v", err)
	}
	signal := auth.WithStepUpSignal(ctx)
	aged := c.minter(authz.Owner, time.Hour)
	if _, err := service.Mint(signal, aged.session, enrolmentInput(pair...)); !errors.Is(err, apitoken.ErrForbidden) || !auth.StepUpRequired(signal) {
		t.Errorf("aged OIDC Owner mint = %v", err)
	}
	admin := c.minter(authz.Admin, 0)
	profile, err := service.Mint(ctx, admin.session, enrolmentInput(pair...))
	if err != nil {
		t.Fatalf("OIDC Admin mint = %v", err)
	}
	use, err := service.AdmitGrantedAgent(ctx, profile.Secret, "POST /api/v1/mdm/enrolment-profiles", apitoken.AgentEnrolmentProfiles)
	if err != nil || use.MintedByUserID != admin.user.String() {
		t.Fatalf("Admin profile admission = %+v, %v", use, err)
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return auth.RequireEnrolmentProfileIssuer(ctx, tx, admin.user, uuid.MustParse(profile.Token.ID), use.UseID, true)
	}); err != nil {
		t.Fatalf("Admin profile issuer at delivery: %v", err)
	}
	unsigned := seedAdmissionOwner(ctx, t, c.pool)
	c.exec(`UPDATE sessions SET oidc_identity_id=NULL WHERE user_id=$1`, unsigned.UserID)
	if _, err := service.Mint(ctx, unsigned, enrolmentInput(pair...)); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("session with no provider identity mint = %v", err)
	}
}

// The capability is only ever an addition to one admitted agent operation. No
// other bearer entry accepts it, and no other grant name is admitted.
func TestEnrolmentProfileCapabilityIsNotAStandaloneScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := startAdmissionHarness(t).ApplicationPool()
	service := newAdmissionService(t, pool, 1000)
	owner := seedAdmissionOwner(ctx, t, pool)
	minted, err := service.Mint(ctx, owner, enrolmentInput(apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles))
	if err != nil {
		t.Fatal(err)
	}
	const route = "POST /api/v1/mdm/enrolment-profiles"
	if _, err := service.Authorize(ctx, minted.Secret, apitoken.AgentEnrolmentProfiles); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("Authorize = %v", err)
	}
	if err := storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := service.AuthorizeInTx(ctx, tx, minted.Secret, apitoken.AgentEnrolmentProfiles)
		return err
	}); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("AuthorizeInTx = %v", err)
	}
	for _, grant := range []apitoken.Scope{"", apitoken.AgentOperations, apitoken.FleetConfigApply, "agent:future"} {
		if _, err := service.AdmitGrantedAgent(ctx, minted.Secret, route, grant); !errors.Is(err, apitoken.ErrForbidden) {
			t.Errorf("grant %q = %v", grant, err)
		}
	}
	if _, err := service.AdmitGrantedAgent(ctx, minted.Secret, "", apitoken.AgentEnrolmentProfiles); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("unnamed operation = %v", err)
	}
	var uses int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events WHERE operation='use'`).Scan(&uses); err != nil || uses != 0 {
		t.Errorf("refusals recorded %d uses, %v", uses, err)
	}
	actor, err := service.AdmitGrantedAgent(ctx, minted.Secret, route, apitoken.AgentEnrolmentProfiles)
	if err != nil || actor.MintedByUserID != owner.UserID {
		t.Fatalf("admission = %+v %v", actor, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events WHERE id=$1 AND operation='use' AND actor_token_id=$2 AND actor_user_id=$3 AND request_operation=$4`, actor.UseID, minted.Token.ID, owner.UserID, route).Scan(&uses); err != nil || uses != 1 {
		t.Errorf("admission recorded %d uses, %v", uses, err)
	}
}
