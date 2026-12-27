package appinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ValidIdempotencyKey is the optional key's shape on both delivery routes:
// one visible ASCII value within the published idempotency bounds.
func ValidIdempotencyKey(key string) bool {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil || uint64(len(key)) < limits.IdempotencyKeyMinimumASCIIBytes || uint64(len(key)) > limits.IdempotencyKeyMaximumASCIIBytes {
		return false
	}
	for _, character := range []byte(key) {
		if character < '!' || character > '~' {
			return false
		}
	}
	return true
}

type requester struct{ user, session, agentUse *uuid.UUID }

// requesterOf names who asked: a browser session's user and session, or an
// agent credential's issuing user and grant use. A session without canonical
// identity records nothing rather than a guess.
func requesterOf(session auth.Session) requester {
	user, err := canonicalid.Read(session.UserID)
	if err != nil {
		return requester{}
	}
	if session.AgentGrant != nil || session.SelectedGrant != nil {
		use := session.TokenUseID()
		if !use.Valid {
			return requester{}
		}
		return requester{user: &user, agentUse: &use.UUID}
	}
	sid, err := canonicalid.Read(session.ID)
	if err != nil {
		return requester{}
	}
	return requester{user: &user, session: &sid}
}

// replayKey is one actor-scoped Idempotency-Key. It shares the remote
// operation receipt table: the domain prefix keeps its digests disjoint from
// every other operation's, and the actor is part of both the digest and the
// lookup. An agent credential's keys are scoped to that credential, not to
// its issuing user's browser sessions.
type replayKey struct {
	actor       uuid.UUID
	digest      [sha256.Size]byte
	fingerprint [sha256.Size]byte
}

func newReplayKey(session auth.Session, input Input, agent bool) (*replayKey, error) {
	if input.IdempotencyKey == "" {
		return nil, nil
	}
	chunks := make([]string, 0, len(input.Package.Chunks))
	for _, chunk := range input.Package.Chunks {
		chunks = append(chunks, hex.EncodeToString(chunk[:]))
	}
	purpose := "application"
	if agent {
		purpose = "agent"
	}
	canonical, err := json.Marshal(struct {
		Purpose          string   `json:"purpose"`
		EnrolmentID      string   `json:"enrolmentId"`
		PackageURL       string   `json:"packageUrl"`
		SHA256           string   `json:"sha256"`
		Size             int64    `json:"size"`
		ChunkSize        int64    `json:"chunkSize"`
		Chunks           []string `json:"chunkSHA256s"`
		BundleIdentifier string   `json:"bundleIdentifier"`
		ExpectedVersion  string   `json:"expectedVersion"`
	}{purpose, input.EnrolmentID, input.Package.URL, hex.EncodeToString(input.Package.SHA256[:]), int64(input.Package.Size), int64(input.Package.ChunkSize), chunks, input.BundleIdentifier, input.ExpectedVersion})
	if err != nil {
		return nil, ErrInvalidDelivery
	}
	return deliveryReplayKey(session, input.IdempotencyKey, canonical)
}

func deliveryReplayKey(session auth.Session, key string, canonical []byte) (*replayKey, error) {
	if !ValidIdempotencyKey(key) {
		return nil, ErrInvalidDelivery
	}
	actor, err := canonicalid.Read(session.UserID)
	if err != nil {
		return nil, ErrForbidden
	}
	scope := "session-user:" + actor.String()
	if grant := session.SelectedGrant; grant != nil {
		if grant.TokenID == uuid.Nil || session.AgentGrant != nil {
			return nil, ErrForbidden
		}
		scope = "selected-token:" + grant.TokenID.String()
	} else if session.AgentGrant != nil {
		if session.AgentGrant.TokenID == uuid.Nil {
			return nil, ErrForbidden
		}
		scope = "agent-credential:" + session.AgentGrant.TokenID.String()
	}
	return &replayKey{
		actor:       actor,
		digest:      sha256.Sum256([]byte("brewmdm.mdm-application-delivery/v1:" + scope + ":" + key)),
		fingerprint: sha256.Sum256(append([]byte("brewmdm.mdm-application-delivery-request/v1:"), canonical...)),
	}, nil
}

// replay serialises same-key requests and rechecks live authority before
// disclosing an existing key through either a receipt or a conflict. This path
// takes no target locks; a missing receipt leaves authority checks to createTx.
func (key *replayKey) replay(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, result *Delivery, agent *AgentDelivery) (bool, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-application-delivery-receipt/v1:"+hex.EncodeToString(key.digest[:])); err != nil {
		return false, err
	}
	var fingerprint, body []byte
	err := tx.QueryRow(ctx, `SELECT request_fingerprint,response_json FROM mdm_remote_operation_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2`, key.digest[:], key.actor).Scan(&fingerprint, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Catalogue replays must pin published membership before locking the
	// requester, in the same order as the original selection.
	if capability == authz.OperationsCreate {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return false, err
		}
	}
	if err := requireCreateAuthority(ctx, tx, session, capability); err != nil {
		return false, err
	}
	if !bytes.Equal(fingerprint, key.fingerprint[:]) {
		return false, ErrIdempotencyConflict
	}
	var target any = result
	if agent != nil {
		target = agent
	}
	if err := json.Unmarshal(body, target); err != nil {
		return false, fmt.Errorf("stored application delivery receipt is unreadable: %w", err)
	}
	return true, nil
}

// requireCreateAuthority is the one live authority check of a delivery, for a
// browser session or an agent grant: new deliveries, existing receipts and
// target-discovery misses share it. It neither checks a target nor records an
// agent grant effect.
func requireCreateAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability) error {
	if session.SelectedGrant != nil {
		if capability != authz.OperationsCreate {
			return ErrForbidden
		}
		_, err := auth.ResolveSelectedActor(ctx, tx, session, "packages:install")
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	if session.AgentGrant == nil {
		return requireCreate(ctx, tx, session, capability)
	}
	err := auth.RequireAgentGrant(ctx, tx, session, capability, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

func (key *replayKey) store(ctx context.Context, tx pgx.Tx, result Delivery, agent *AgentDelivery) error {
	var receipt any = result
	if agent != nil {
		receipt = *agent
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_remote_operation_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$3,$4,$5)`, key.digest[:], key.actor, key.fingerprint[:], body, now)
	return err
}

// recordAccepted appends the one audit fact of an accepted delivery in the
// delivery's own transaction, attributed to the requester.
func (service *Service) recordAccepted(ctx context.Context, tx pgx.Tx, session auth.Session, input Input, result Delivery, agent *AgentDelivery) error {
	who := requesterOf(session)
	if who.user == nil {
		return ErrForbidden
	}
	fact := audit.MDMApplicationDelivery{Actor: *who.user, Enrolment: uuid.MustParse(input.EnrolmentID), Agent: agent != nil, BundleIdentifier: input.BundleIdentifier, ExpectedVersion: input.ExpectedVersion, PackageSHA256: input.Package.SHA256}
	if session.SelectedGrant != nil {
		fact.AgentCredential = session.SelectedGrant.TokenID
	} else if session.AgentGrant != nil {
		fact.AgentCredential = session.AgentGrant.TokenID
	} else {
		fact.Session = *who.session
	}
	id, commandUUID, at := result.ID, result.CommandUUID, result.RequestedAt
	if agent != nil {
		id, at = agent.ID, agent.RequestedAt
		commandUUID = ""
		if agent.CommandUUID != nil {
			commandUUID = *agent.CommandUUID
		}
		fact.Declaration = agent.Route == "declaration"
	}
	delivery, err := canonicalid.Read(id)
	if err != nil {
		return err
	}
	fact.Delivery, fact.At = delivery, at
	if commandUUID != "" {
		if fact.CommandUUID, err = canonicalid.Read(commandUUID); err != nil {
			return err
		}
	}
	entry, err := audit.NewMDMApplicationDeliveryRequested(fact)
	if err != nil {
		return err
	}
	return service.appender.Append(ctx, tx, entry)
}
