// Package agentrollout enrols the BrewMDM agent on Macs in groups with
// automatic agent rollout on. For each such Mac it mints a short-lived,
// one-device enrolment token at the moment the Mac's own MDM check-in collects
// it, sends it in a managed preferences profile, admits the agent that presents
// it only while the Mac still qualifies, and links the two device records.
//
// The token exists only in the answer to that check-in. The queued command, the
// delivery row, audit and every API hold a reference to the delivery instead.
package agentrollout

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

var (
	// ErrInvalid is an incomplete dependency or a malformed identifier.
	ErrInvalid = errors.New("agent rollout request is invalid")
	// ErrUnavailable is a stored delivery that changed or lacks what it needs.
	ErrUnavailable = errors.New("agent rollout is unavailable")
	// ErrNotEligible refuses a retry for a Mac the server would not send a
	// token to: see eligibleSQL and agentVariant.
	ErrNotEligible = errors.New("this Mac cannot take an automatic agent enrolment")
	// ErrInProgress refuses a retry while a delivery is still running.
	ErrInProgress = errors.New("an automatic agent enrolment is already in progress on this Mac")
)

// Delivery states and close reasons, as stored.
const (
	StateQueued    = "queued"
	StateDelivered = "delivered"
	StateEnrolled  = "enrolled"
	StateClosed    = "closed"

	reasonAlreadyEnrolled  = "already-enrolled"
	reasonDeviceMismatch   = "device-mismatch"
	reasonPlacementRefused = "placement-refused"
)

// States lists every delivery state.
func States() []string { return []string{StateQueued, StateDelivered, StateEnrolled, StateClosed} }

// CloseReasons lists every reason a delivery closes without an enrolment.
func CloseReasons() []string {
	return []string{"expired", "incomplete", "carrier-refused", "policy-off", "policy-changed", "left-group", "enrolment-ended", "generation-rotated", reasonAlreadyEnrolled, reasonDeviceMismatch, reasonPlacementRefused}
}

// LookupMAC derives the stored lookup value of a token under one key version.
// The endpoint package owns the derivation, because it redeems the token.
type LookupMAC func(key []byte, version uint16, capability []byte) []byte

// Config is what minting and addressing a token needs.
type Config struct {
	// LookupKey and LookupKeyVersion are the serving pre-authorised enrolment
	// key. Without one the server mints nothing and starts no delivery.
	LookupKey        []byte
	LookupKeyVersion uint16
	LookupMAC        LookupMAC
	// ApprovalOrigin is the console, which can differ from the agent origin.
	ApprovalOrigin string
}

// Service owns automatic agent enrolment deliveries.
type Service struct {
	pool   *pgxpool.Pool
	config Config
	limits limits
	random io.Reader
}

// NewService returns the delivery service. A config with no lookup key is
// valid: the service then settles and lists deliveries but starts none.
func NewService(pool *pgxpool.Pool, config Config) (*Service, error) {
	if pool == nil || config.LookupMAC == nil || (len(config.LookupKey) == 0) != (config.LookupKeyVersion == 0) || config.LookupKeyVersion > 32767 {
		return nil, ErrInvalid
	}
	bounds, err := loadLimits()
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, config: config, limits: bounds, random: rand.Reader}, nil
}

// origins returns where agents reach the server, and the console when that is a
// different origin. An instance keeps the agent origin it first served, so the
// stored one decides and not the configured device origin.
func (service *Service) origins(ctx context.Context, tx pgx.Tx) (agent, approval string, err error) {
	if err := tx.QueryRow(ctx, `SELECT COALESCE(agent_origin,'') FROM brewmdm_instance_identity WHERE singleton`).Scan(&agent); err != nil {
		return "", "", err
	}
	if agent == "" {
		return "", "", ErrUnavailable
	}
	if service.config.ApprovalOrigin != agent {
		approval = service.config.ApprovalOrigin
	}
	return agent, approval, nil
}

func (service *Service) canMint() bool { return len(service.config.LookupKey) != 0 }

// delivery is one stored row, locked by the transaction that read it.
type delivery struct {
	id, enrolment, generation, sourceGroup, targetGroup, installCommand uuid.UUID
	policyRevision                                                      int64
	attempt                                                             int
	state                                                               string
	createdAt                                                           time.Time
}

const deliveryColumns = `delivery.id,delivery.enrolment_id,delivery.authentication_generation,delivery.source_group_id,delivery.target_group_id,delivery.install_command_id,delivery.policy_revision,delivery.attempt,delivery.state,delivery.created_at`

const lockDeliverySQL = `SELECT ` + deliveryColumns + ` FROM mdm_agent_rollout_deliveries AS delivery WHERE delivery.id=$1 FOR UPDATE`

const lockCommandDeliverySQL = `SELECT ` + deliveryColumns + ` FROM mdm_agent_rollout_deliveries AS delivery WHERE delivery.install_command_id=$1 FOR UPDATE`

func scanDelivery(row pgx.Row) (delivery, error) {
	var value delivery
	err := row.Scan(&value.id, &value.enrolment, &value.generation, &value.sourceGroup, &value.targetGroup, &value.installCommand, &value.policyRevision, &value.attempt, &value.state, &value.createdAt)
	return value, err
}

func (value delivery) live() bool { return value.state == StateQueued || value.state == StateDelivered }

func (value delivery) fact(now time.Time) audit.MDMAgentRolloutDelivery {
	return audit.MDMAgentRolloutDelivery{Enrolment: value.enrolment, Delivery: value.id, Attempt: value.attempt, At: now.UTC()}
}

// closeDelivery ends a locked live delivery without an enrolment. Its token, if one
// was sent, stops working at once: admission requires a live delivery.
func closeDelivery(ctx context.Context, tx pgx.Tx, value delivery, reason string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_agent_rollout_deliveries SET state='closed',close_reason=$2,settled_at=$3 WHERE id=$1 AND state IN ('queued','delivered')`, value.id, reason, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	entry, err := audit.NewMDMAgentRolloutDeliverySettled(value.fact(now), reason, uuid.Nil)
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}
