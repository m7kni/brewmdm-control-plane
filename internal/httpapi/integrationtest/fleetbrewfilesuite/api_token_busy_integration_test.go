package fleetbrewfilesuite

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
)

func TestAPITokenPlanReadDuringApplyReturnsRetryableConflict(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	minted, err := f.tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "plan and apply", Scopes: []apitoken.Scope{apitoken.FleetConfigPlan, apitoken.FleetConfigApply}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := f.tokens.AdmitApply(f.ctx, minted.Secret)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err := f.tokens.RevalidateApplyInTx(f.ctx, tx, minted.Secret, actor); err != nil {
		t.Fatal(err)
	}
	// Body validation follows token authorization; the live apply's lock must
	// produce a conflict before the ordinary plan route can read this body.
	response := f.serve("plan", minted.Secret, "", []byte(`{}`))
	var body struct {
		Error     string `json:"error"`
		Retryable bool   `json:"retryable"`
	}
	if response.Code != 409 || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Error != "apply-conflict" || !body.Retryable {
		t.Fatalf("plan beside apply=%d %s", response.Code, response.Body.String())
	}
}
