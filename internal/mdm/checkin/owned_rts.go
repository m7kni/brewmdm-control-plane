package checkin

import (
	"bytes"
	"context"
	"errors"
	"reflect"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// rtsTransition is an owner-private expected OWN write, not the narrow R2
// observation of a competing same-plan terminal transition. All non-default
// columns and the bounded rival/absence witness are captured BEFORE DML.
type rtsTransition struct {
	metadata                    *rtsMetadata
	prepared                    *preparedRTS
	enrolment, plan             pgtype.UUID
	channel, state              string
	before, post, rival, choice []byte
	ownChoice                   bool
	bound                       bool
}

func beginRTSTransition(ctx context.Context, tx pgx.Tx, m *rtsMetadata, p *preparedRTS, enrolment, plan pgtype.UUID, channel, state string, body []byte) (*rtsTransition, error) {
	if !nonzeroProducerID(enrolment) || !nonzeroProducerID(plan) {
		return nil, ErrUnauthenticated
	}
	t := &rtsTransition{metadata: m, prepared: p, enrolment: enrolment, plan: plan, channel: channel}
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(p) FROM mdm_return_to_service_plans p WHERE id=$1 AND enrolment_id=$2 AND device_channel_id=$3`, plan, enrolment, channel).Scan(&t.before); err != nil {
		return nil, err
	}
	if m != nil && (!m.valid(ctx, m.service) || !bytes.Equal(m.plan, t.before)) {
		return nil, ErrUnauthenticated
	}
	// Only the best OTHER row is relevant after this row's known demotion.
	// No retained-history load and no fallback to that plan within this request.
	err := tx.QueryRow(ctx, `SELECT to_jsonb(p) FROM mdm_return_to_service_plans p WHERE enrolment_id=$1 AND device_channel_id=$2 AND id<>$3 ORDER BY (state='approved') DESC,approved_at DESC,id DESC LIMIT 1`, enrolment, channel, plan).Scan(&t.rival)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err = t.declare(ctx, tx, state, body); err != nil {
		return nil, err
	}
	return t, nil
}
func (t *rtsTransition) declare(ctx context.Context, tx pgx.Tx, state string, body []byte) error {
	if t == nil || state != "consumed" && state != "expired" || state == "consumed" && len(body) != 32 {
		return ErrUnauthenticated
	}
	t.state = state
	t.bound = false
	var err error
	if state == "consumed" {
		err = tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('state','consumed','terminal_at',NULL,'consumed_body_sha256',$2::bytea)`, t.before, body).Scan(&t.post)
	} else {
		err = tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('state','expired','terminal_at',NULL)`, t.before).Scan(&t.post)
	}
	if err != nil {
		return err
	}
	// This is a pure known-own-write projection of the EXACT native ordering.
	// The unknown native terminal timestamp is irrelevant to selector ranking.
	var id pgtype.UUID
	err = tx.QueryRow(ctx, `SELECT (p->>'id')::uuid FROM (VALUES($1::jsonb),($2::jsonb)) v(p) WHERE p IS NOT NULL ORDER BY (p->>'state'='approved') DESC,(p->>'approved_at')::timestamptz DESC,(p->>'id')::uuid DESC LIMIT 1`, t.post, t.rival).Scan(&id)
	if err != nil {
		return err
	}
	if !nonzeroProducerID(id) {
		return ErrUnauthenticated
	}
	t.ownChoice = id == t.plan
	t.choice = t.rival
	return nil
}
func (t *rtsTransition) bind(ctx context.Context, tx pgx.Tx, stamp pgtype.Timestamptz) error {
	if t == nil || t.bound || !finiteProducerTime(stamp) {
		return ErrUnauthenticated
	}
	if err := tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('terminal_at',$2::timestamptz)`, t.post, stamp).Scan(&t.post); err != nil {
		return err
	}
	if t.ownChoice {
		t.choice = t.post
	}
	t.bound = true
	return nil
}
func (t *rtsTransition) compare(ctx context.Context, tx pgx.Tx) error {
	if t == nil || !t.bound {
		return ErrUnauthenticated
	}
	if t.metadata != nil {
		if err := t.metadata.compareSigner(ctx, tx); err != nil {
			return err
		}
	}
	var row, choice []byte
	var deleted bool
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(p),NOT EXISTS(SELECT 1 FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans p WHERE id=$1`, t.plan).Scan(&row, &deleted); err != nil {
		return err
	}
	if !deleted || !bytes.Equal(row, t.post) {
		return ErrUnauthenticated
	}
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(p) FROM mdm_return_to_service_plans p WHERE enrolment_id=$1 AND device_channel_id=$2 ORDER BY (state='approved') DESC,approved_at DESC,id DESC LIMIT 1`, t.enrolment, t.channel).Scan(&choice); err != nil {
		return err
	}
	if !bytes.Equal(choice, t.choice) {
		return ErrUnauthenticated
	}
	if t.state == "consumed" && t.prepared != nil {
		p := t.prepared
		if !p.valid(ctx) || p.lockedTx != tx {
			return ErrUnauthenticated
		}
		envelope, err := fetchEscrowEnvelope(ctx, tx, false)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(envelope, p.bundle.envelope) {
			return ErrUnauthenticated
		}
		// Only the original plan's optional bootstrap is an output dependency.
		// The retained rival is NEVER opened/decrypted or used for this response.
		if p.bundle.plan.appPreservation {
			token, err := fetchEscrowToken(ctx, tx, t.channel, "bootstrap")
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(token, p.bundle.token) {
				return ErrUnauthenticated
			}
		}
		var challenge, rights []byte
		err = tx.QueryRow(ctx, `SELECT (SELECT to_jsonb(c) FROM mdm_scep_challenges c JOIN mdm_issued_profile_identities i ON i.challenge_sha256=c.digest WHERE i.certificate_sha256=$1),(SELECT to_jsonb(r) FROM mdm_issued_profile_rights r JOIN mdm_issued_profile_identities i USING(challenge_sha256) WHERE i.certificate_sha256=$1)`, p.bundle.signer[:]).Scan(&challenge, &rights)
		if err != nil {
			return err
		}
		var exact bool
		if err = tx.QueryRow(ctx, `SELECT $1::jsonb->'challenge' IS NOT DISTINCT FROM COALESCE($2::jsonb,'null'::jsonb) AND $1::jsonb->'rights' IS NOT DISTINCT FROM COALESCE($3::jsonb,'null'::jsonb)`, p.bundle.lifecycle, challenge, rights).Scan(&exact); err != nil {
			return err
		}
		if !exact {
			return ErrUnauthenticated
		}
	}
	return nil
}

// The native signer/lifecycle/instance/eligibility subset is unchanged by RTS
// plan writes. This reader does not compare the transaction's own mutation to
// an old plan preimage or discover a newly selected plan after the last tail.
func (m *rtsMetadata) compareSigner(ctx context.Context, tx pgx.Tx) error {
	if !m.valid(ctx, m.service) {
		return ErrUnauthenticated
	}
	fresh := &rtsMetadata{service: m.service, ctx: ctx, request: m.request, purpose: m.purpose, digest: m.digest, der: m.der, notBefore: m.notBefore, notAfter: m.notAfter}
	fresh.owner = fresh
	if err := fresh.readSigner(ctx, tx); err != nil {
		return err
	}
	if m.instance != fresh.instance || !reflect.DeepEqual(m.signer, fresh.signer) || !bytes.Equal(m.lifecycle, fresh.lifecycle) || !bytes.Equal(m.enrolment, fresh.enrolment) {
		return ErrUnauthenticated
	}
	return nil
}
