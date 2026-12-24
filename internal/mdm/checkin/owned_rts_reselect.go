package checkin

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"

	"github.com/jackc/pgx/v5"
)

// Under the original owned channel/lineage/target prefix a competing consumer
// may already have terminalised the SAME selected approval. Native policy then
// answers false (not an error and never a second true answer). The bounded
// observation below accepts only that native early-negative classification:
// every immutable plan column, signer/instance/target and selector ID must
// still match. It never falls through to a different plan or prepares material.
// This is not an expected OWN postimage learned from a readback.
func (m *rtsMetadata) reselectNative(ctx context.Context, tx pgx.Tx, service *PostgresService) (*rtsMetadata, error) {
	if !m.valid(ctx, service) {
		return nil, ErrUnauthenticated
	}
	fresh := &rtsMetadata{service: service, ctx: ctx, request: m.request, purpose: m.purpose, digest: m.digest, der: m.der, notBefore: m.notBefore, notAfter: m.notAfter}
	fresh.owner = fresh
	if err := fresh.readSigner(ctx, tx); err != nil {
		return nil, err
	}
	if m.instance != fresh.instance || !reflect.DeepEqual(m.signer, fresh.signer) || !bytes.Equal(m.lifecycle, fresh.lifecycle) || !bytes.Equal(m.enrolment, fresh.enrolment) {
		return nil, ErrUnauthenticated
	}
	if rtsEligible(m.signer) {
		if err := fresh.readPlan(ctx, tx); err != nil {
			return nil, err
		}
	}
	if bytes.Equal(m.plan, fresh.plan) && m.hasPlan == fresh.hasPlan {
		if m.reason == fresh.reason {
			return m, nil
		}
		if m.reason == "" && fresh.reason == "expired" {
			// Time, not crypto failure, selected the native expiry negative.
			// Discard now-unused prepared material before any E/secret compare.
			return fresh, nil
		}
		return nil, ErrUnauthenticated
	}
	if m.reason != "" || !m.hasPlan || !fresh.hasPlan || m.planID != fresh.planID || !nativeTerminalRTSState(fresh.state) {
		return nil, ErrUnauthenticated
	}
	var before, after map[string]json.RawMessage
	if json.Unmarshal(m.plan, &before) != nil || json.Unmarshal(fresh.plan, &after) != nil {
		return nil, ErrUnauthenticated
	}
	for _, key := range []string{"state", "terminal_at", "consumed_body_sha256"} {
		delete(before, key)
		delete(after, key)
	}
	if !reflect.DeepEqual(before, after) {
		return nil, ErrUnauthenticated
	}
	return fresh, nil
}
func nativeTerminalRTSState(state string) bool {
	switch state {
	case "consumed", "revoked", "voided", "expired":
		return true
	default:
		return false
	}
}
