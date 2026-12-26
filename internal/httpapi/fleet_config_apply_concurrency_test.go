package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestFleetApplyTokenReadLockIsBounded(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	token, err := f.tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "multi-scope", Scopes: []apitoken.Scope{apitoken.FleetConfigApply, apitoken.FleetConfigPlan}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := f.tokens.AdmitApply(f.ctx, token.Secret)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err = f.tokens.RevalidateApplyInTx(f.ctx, tx, token.Secret, actor); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	_, err = f.tokens.Authorize(ctx, token.Secret, apitoken.FleetConfigPlan)
	if !errors.Is(err, apitoken.ErrBusy) {
		t.Fatalf("concurrent token read=%v, want bounded retryable conflict", err)
	}
}

// Both admission and revalidation are production authorities. The concurrent
// transaction commits after admission, so the business boundary must refuse it.
func TestFleetApplyAuthorityChangesAfterAdmission(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"revocation", "demotion"} {
		t.Run(change, func(t *testing.T) {
			f := newFleetApplyFixture(t)
			actor, err := f.tokens.AdmitApply(f.ctx, f.apply.Secret)
			if err != nil {
				t.Fatal(err)
			}
			if change == "revocation" {
				err = f.tokens.Revoke(f.ctx, f.owner, f.apply.Token.ID)
			} else {
				_, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, f.owner.UserID)
			}
			if err != nil {
				t.Fatal(err)
			}
			tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			err = f.tokens.RevalidateApplyInTx(f.ctx, tx, f.apply.Secret, actor)
			want := apitoken.ErrUnauthorized
			if change == "demotion" {
				want = apitoken.ErrForbidden
			}
			if !errors.Is(err, want) {
				t.Fatalf("%s after admission=%v, want %v", change, err, want)
			}
			var used bool
			if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT last_used_at IS NOT NULL FROM api_tokens WHERE id=$1`, f.apply.Token.ID).Scan(&used); err != nil || !used {
				t.Fatalf("committed admission lost: used=%v error=%v", used, err)
			}
		})
	}
}

func TestFleetApplyAuthoritySerializationIsRetryable(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"token", "minter", "publication-minter"} {
		t.Run(target, func(t *testing.T) {
			f := newFleetApplyFixture(t)
			actor, err := f.tokens.AdmitApply(f.ctx, f.apply.Secret)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			// Establish the business snapshot before another writer changes authority.
			if _, err = tx.Exec(f.ctx, `SELECT count(*) FROM api_tokens`); err != nil {
				t.Fatal(err)
			}
			switch target {
			case "token":
				_, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE api_tokens SET last_used_at=clock_timestamp() WHERE id=$1`, f.apply.Token.ID)
			default:
				// A lock alone leaves no newer row version for the serializable
				// reader to conflict with. Preserve the minter's active state.
				_, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE users SET state=state WHERE id=$1`, f.owner.UserID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if target == "publication-minter" {
				section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Required: []string{}, Prohibited: []string{}}
				input, inputErr := policy.NewAuthoringInput(section, section)
				if inputErr != nil {
					t.Fatal(inputErr)
				}
				_, err = f.policy.PublishForFleetApplyTx(f.ctx, tx, policy.FleetApplyActivation{TokenID: f.apply.Token.ID, MinterUserID: f.owner.UserID, IdempotencyDigest: digestOf("authority"), RequestFingerprint: digestOf("authority fingerprint"), Input: input})
				if !errors.Is(err, policy.ErrPublishConflict) {
					t.Fatalf("publication authority=%v, want retryable conflict", err)
				}
			} else {
				err = f.tokens.RevalidateApplyInTx(f.ctx, tx, f.apply.Secret, actor)
				if !errors.Is(err, apitoken.ErrBusy) {
					t.Fatalf("apply authority=%v, want retryable conflict", err)
				}
				response := httptest.NewRecorder()
				writeFleetApplyFailure(response, err)
				requireApplyError(t, response, 409, "apply-conflict")
			}
		})
	}
}

// Pausing after publication reproduces the former gap between a committed
// signed policy and the separate update recording its Brewfile ownership.
type pausedBrewfilePublisher struct {
	service   *policy.Service
	published chan struct{}
	release   chan struct{}
}

func (p *pausedBrewfilePublisher) pause(ctx context.Context, r policy.ActivationReceipt, e error) (policy.ActivationReceipt, error) {
	if e != nil {
		return r, e
	}
	close(p.published)
	select {
	case <-p.release:
		return r, nil
	case <-ctx.Done():
		return policy.ActivationReceipt{}, ctx.Err()
	}
}
func (p *pausedBrewfilePublisher) Activate(ctx context.Context, r policy.ActivationRequest) (policy.ActivationReceipt, error) {
	a, e := p.service.Activate(ctx, r)
	return p.pause(ctx, a, e)
}
func (p *pausedBrewfilePublisher) ActivateScoped(ctx context.Context, r policy.ScopedActivationRequest) (policy.ActivationReceipt, error) {
	a, e := p.service.ActivateScoped(ctx, r)
	return p.pause(ctx, a, e)
}
func (p *pausedBrewfilePublisher) ActivateInTx(ctx context.Context, tx pgx.Tx, r policy.ActivationRequest) (policy.ActivationReceipt, error) {
	a, e := p.service.ActivateInTx(ctx, tx, r)
	return p.pause(ctx, a, e)
}
func (p *pausedBrewfilePublisher) ActivateScopedInTx(ctx context.Context, tx pgx.Tx, r policy.ScopedActivationRequest) (policy.ActivationReceipt, error) {
	a, e := p.service.ActivateScopedInTx(ctx, tx, r)
	return p.pause(ctx, a, e)
}

func TestFleetApplyDeleteCannotOrphanConsoleActivation(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	id := f.consoleBrewfile("Console tools", "brew \"git\"\n")
	key := "imported-brewfile-" + id
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", key, nil})
	plan := f.planOf(bundle)
	p := &pausedBrewfilePublisher{service: f.policy, published: make(chan struct{}), release: make(chan struct{}, 1)}
	service := brewfile.NewService(f.h.ApplicationPool(), p)
	ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
	defer cancel()
	activated := make(chan error, 1)
	go func() {
		_, err := service.Activate(ctx, f.owner, brewfile.ActivateInput{ID: id, IdempotencyDigest: endpoint.IdempotencyDigest(digestOf("console concurrent")), RequestFingerprint: endpoint.RequestFingerprint(digestOf("console concurrent fingerprint"))})
		activated <- err
	}()
	defer close(p.release)
	select {
	case <-p.published:
	case err := <-activated:
		t.Fatalf("activation before publication: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	deleted := make(chan *httptest.ResponseRecorder, 1)
	go func() { deleted <- f.serve("apply", f.apply.Secret, "delete-console-0001", applyBody(bundle, plan)) }()
	// An apply must either wait for this publishing transaction or refuse it.
	deadline := time.Now().Add(5 * time.Second)
	var response *httptest.ResponseRecorder
waitForDelete:
	for {
		select {
		case response = <-deleted:
			if response.Code == 200 {
				t.Fatal("delete committed while console publication had not recorded ownership")
			}
			break waitForDelete
		default:
		}
		var waiting int
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("apply neither waited nor refused concurrent activation")
		}
		time.Sleep(10 * time.Millisecond)
	}
	p.release <- struct{}{}
	if err := <-activated; err != nil {
		t.Fatal(err)
	}
	if response == nil {
		select {
		case response = <-deleted:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	var failure struct {
		Error string `json:"error"`
	}
	if response.Code != 409 || json.Unmarshal(response.Body.Bytes(), &failure) != nil || (failure.Error != "apply-conflict" && failure.Error != "resource-in-use") {
		t.Fatalf("concurrent delete=%d %s", response.Code, response.Body.String())
	}

	var revision uint64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT compiled_policy_revision FROM brewfiles WHERE id=$1`, id).Scan(&revision); err != nil || revision == 0 {
		t.Fatalf("ownership revision=%d error=%v", revision, err)
	}
}
