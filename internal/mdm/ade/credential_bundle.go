package ade

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// The transcript retains ciphertext and projections only. Capturing the whole
// selected sets also witnesses ABSENT outcomes, pending alternatives, replay
// operations, missing keys, and latest-candidate choices. No cursor/session or
// mutable sync progress participates in credential authentication.
type credentialBundle struct {
	envelope     txentry.EnvelopeSnapshot
	observed     time.Time
	coordinates  CredentialCoordinates
	identity     AccountIdentity
	expiry       *time.Time
	quarantine   bool
	headIntent   string
	headTerminal *string
	tokens       map[string]brewcrypto.SealedMDMADEToken
	tokenCreated map[string]time.Time
	keys         map[string]credentialKeyRow
	states       map[string]credentialStateRow
	candidates   map[string]credentialCandidateRow
}
type credentialKeyRow struct {
	Sealed  brewcrypto.SealedADEOnboarding
	Created time.Time
}
type credentialStateRow struct {
	Sealed                  brewcrypto.SealedADEOnboarding
	Kind, Intent, Operation string
}
type credentialCandidateRow struct {
	Sealed            brewcrypto.SealedADEOnboarding
	Intent, Operation string
	Created           time.Time
}
type credentialBundleReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func fetchCredentialEnvelope(ctx context.Context, r onboardingReader, lock bool) (txentry.EnvelopeSnapshot, error) {
	var e txentry.EnvelopeSnapshot
	q := `SELECT instance_id::text,envelope_revision,dek_generation,wrapping_key_version,aad_version,nonce,ciphertext,tag FROM instance_dek_envelopes WHERE singleton`
	if lock {
		q += ` FOR SHARE`
	}
	if r.QueryRow(ctx, q).Scan(&e.InstanceID, &e.Revision, &e.DEKGeneration, &e.WrappingKeyVersion, &e.AADVersion, &e.Nonce, &e.Ciphertext, &e.Tag) != nil {
		return e, ErrCustodyUnavailable
	}
	return e, nil
}
func fetchCredentialBundle(ctx context.Context, r credentialBundleReader) (credentialBundle, error) {
	b := credentialBundle{tokenCreated: map[string]time.Time{}, tokens: map[string]brewcrypto.SealedMDMADEToken{}, keys: map[string]credentialKeyRow{}, states: map[string]credentialStateRow{}, candidates: map[string]credentialCandidateRow{}}
	var err error
	b.envelope, err = fetchCredentialEnvelope(ctx, r, false)
	if err != nil {
		return b, err
	}
	var instance string
	if r.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance) != nil || instance != b.envelope.InstanceID {
		return b, ErrCustodyUnavailable
	}
	if r.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&b.observed) != nil {
		return b, ErrCustodyUnavailable
	}
	b.observed = b.observed.UTC()
	var hint, server, name *string
	err = r.QueryRow(ctx, `SELECT secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&b.coordinates.Reference, &b.coordinates.Version, &b.expiry, &hint, &server, &name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return b, ErrCustodyUnavailable
	}
	b.quarantine = err == nil && b.expiry == nil && hint == nil && server == nil && name == nil
	if b.expiry != nil {
		expiry := b.expiry.UTC()
		b.expiry = &expiry
	}
	if hint != nil {
		b.identity.AccountHint = *hint
	}
	if server != nil {
		b.identity.ServerUUID = *server
	}
	if name != nil {
		b.identity.ServerName = *name
	}
	err = r.QueryRow(ctx, `SELECT intent_id::text,terminal_id::text FROM mdm_ade_onboarding_head WHERE singleton`).Scan(&b.headIntent, &b.headTerminal)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return b, ErrCustodyUnavailable
	}
	rows, err := r.Query(ctx, `SELECT custody_id::text,dek_generation,aad_version,nonce,ciphertext,tag,created_at FROM mdm_ade_token_custody`)
	if err != nil {
		return b, ErrCustodyUnavailable
	}
	for rows.Next() {
		var id string
		var s brewcrypto.SealedMDMADEToken
		var created time.Time
		if rows.Scan(&id, &s.DEKGeneration, &s.AADVersion, &s.Nonce, &s.Ciphertext, &s.Tag, &created) != nil {
			rows.Close()
			return b, ErrCustodyUnavailable
		}
		b.tokens[id] = s
		b.tokenCreated[id] = created.UTC()
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return b, ErrCustodyUnavailable
	}
	rows, err = r.Query(ctx, `SELECT key_id::text,dek_generation,aad_version,nonce,ciphertext,tag,created_at FROM mdm_ade_onboarding_key_custody`)
	if err != nil {
		return b, ErrCustodyUnavailable
	}
	for rows.Next() {
		var id string
		var v credentialKeyRow
		if rows.Scan(&id, &v.Sealed.DEKGeneration, &v.Sealed.AADVersion, &v.Sealed.Nonce, &v.Sealed.Ciphertext, &v.Sealed.Tag, &v.Created) != nil {
			rows.Close()
			return b, ErrCustodyUnavailable
		}
		v.Created = v.Created.UTC()
		b.keys[id] = v
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return b, ErrCustodyUnavailable
	}
	rows, err = r.Query(ctx, `SELECT record_id::text,record_kind,intent_id::text,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_ade_onboarding_records`)
	if err != nil {
		return b, ErrCustodyUnavailable
	}
	for rows.Next() {
		var id string
		var v credentialStateRow
		if rows.Scan(&id, &v.Kind, &v.Intent, &v.Operation, &v.Sealed.DEKGeneration, &v.Sealed.AADVersion, &v.Sealed.Nonce, &v.Sealed.Ciphertext, &v.Sealed.Tag) != nil {
			rows.Close()
			return b, ErrCustodyUnavailable
		}
		b.states[id] = v
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return b, ErrCustodyUnavailable
	}
	rows, err = r.Query(ctx, `SELECT candidate_id::text,intent_id::text,operation_digest,created_at,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_ade_onboarding_candidates`)
	if err != nil {
		return b, ErrCustodyUnavailable
	}
	for rows.Next() {
		var id string
		var v credentialCandidateRow
		if rows.Scan(&id, &v.Intent, &v.Operation, &v.Created, &v.Sealed.DEKGeneration, &v.Sealed.AADVersion, &v.Sealed.Nonce, &v.Sealed.Ciphertext, &v.Sealed.Tag) != nil {
			rows.Close()
			return b, ErrCustodyUnavailable
		}
		v.Created = v.Created.UTC()
		b.candidates[id] = v
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return b, ErrCustodyUnavailable
	}
	return b, nil
}
func sameCredentialBundle(a, b credentialBundle) bool {
	// The observation clock is deliberately not a resource identity or snapshot
	// proxy. All actual ciphertext/selector/projection bytes compare exactly.
	a.observed = time.Time{}
	b.observed = time.Time{}
	return reflect.DeepEqual(a, b)
}
