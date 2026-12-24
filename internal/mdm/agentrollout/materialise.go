package agentrollout

import (
	"context"
	"encoding/base64"
	"errors"
	"io"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// tokenBytes is the size of a pre-authorised enrolment token.
const tokenBytes = 32

// Materialiser answers a Mac collecting this package's profile command, and
// passes every other command to the materialiser it wraps.
type Materialiser struct {
	service  *Service
	fallback command.SecretMaterialiser
}

// Materialiser wraps the InstallProfile owner, which may be nil.
func (service *Service) Materialiser(fallback command.SecretMaterialiser) *Materialiser {
	return &Materialiser{service: service, fallback: fallback}
}

const latestAuthorisationStateSQL = `SELECT token.state FROM preauthorized_enrollment_authorizations token WHERE token.managed_delivery_id=$1 ORDER BY token.created_at DESC,token.id DESC LIMIT 1`

// mintTokenSQL authorises one device to enrol into the target group for a
// limited time. The person who saved the setting is the minter of record.
const mintTokenSQL = `INSERT INTO preauthorized_enrollment_authorizations(id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,managed_delivery_id,endpoint_update_variant,target_group_id,expires_at,maximum_uses,created_at)
 SELECT $1,$2,identity.instance_id,$3,$4,setting.updated_by_user_id,delivery.id,$5,delivery.target_group_id,$6,1,$7` + deliveryFrom + `
 CROSS JOIN brewmdm_instance_identity identity WHERE delivery.id=$8 AND identity.singleton AND setting.key IS NOT NULL`

// Materialise mints the delivery's token and returns the profile that carries
// it. The answer to the Mac is the token's only copy; the server keeps its
// keyed digest. A command offered again gets a new token, and only the newest
// token of a delivery is admitted. A delivery that no longer qualifies gets
// none: its command parks, and the sweep records why.
func (materialiser *Materialiser) Materialise(ctx context.Context, tx pgx.Tx, request command.SecretDelivery) ([]byte, error) {
	if request.RequestType != "InstallProfile" {
		return materialiser.other(ctx, tx, request)
	}
	current, err := scanDelivery(tx.QueryRow(ctx, lockCommandDeliverySQL, request.CommandID))
	if errors.Is(err, pgx.ErrNoRows) {
		return materialiser.other(ctx, tx, request)
	}
	if err != nil {
		return nil, err
	}
	service := materialiser.service
	if !service.canMint() || current.enrolment != request.EnrolmentID || !current.live() {
		return nil, command.ErrSecretUnavailable
	}
	reason, err := readReason(ctx, tx, endedReasonSQL, current.id)
	if err != nil {
		return nil, err
	}
	variant, installed, err := agentVariant(ctx, tx, current.enrolment)
	if err != nil {
		return nil, err
	}
	if reason != "" || !installed {
		return nil, command.ErrSecretUnavailable
	}
	var tokenState string
	if err := tx.QueryRow(ctx, latestAuthorisationStateSQL, current.id).Scan(&tokenState); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	token := ""
	if tokenState != "consumed" {
		// An agent that already used its token needs no other. Every other
		// offer, the first included, carries a new one.
		secret := make([]byte, tokenBytes)
		defer clear(secret)
		if _, err := io.ReadFull(service.random, secret); err != nil {
			return nil, err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return nil, err
		}
		digest := service.config.LookupMAC(service.config.LookupKey, service.config.LookupKeyVersion, secret)
		if len(digest) == 0 {
			return nil, ErrInvalid
		}
		tag, err := tx.Exec(ctx, mintTokenSQL, uuid.New(), uuid.New(), int16(service.config.LookupKeyVersion), digest, string(variant), now.Add(seconds(service.limits.TokenLifetimeSeconds)), now, current.id) // #nosec G115 -- NewService bounds the version.
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() != 1 {
			return nil, command.ErrSecretUnavailable
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_agent_rollout_deliveries SET state='delivered',delivered_at=$2 WHERE id=$1`, current.id, now); err != nil {
			return nil, err
		}
		entry, err := audit.NewMDMAgentRolloutTokenDelivered(current.fact(now))
		if err != nil {
			return nil, err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return nil, err
		}
		token = base64.RawURLEncoding.EncodeToString(secret)
	}
	origin, approvalOrigin, err := service.origins(ctx, tx)
	if err != nil {
		return nil, err
	}
	profile, err := enrolmentProfile(variant, origin, approvalOrigin, token)
	if err != nil {
		return nil, err
	}
	defer clear(profile)
	return installProfileCommand(request.CommandUUID, profile)
}

func (materialiser *Materialiser) other(ctx context.Context, tx pgx.Tx, request command.SecretDelivery) ([]byte, error) {
	if materialiser.fallback == nil {
		return nil, command.ErrSecretUnavailable
	}
	return materialiser.fallback.Materialise(ctx, tx, request)
}

// ObserveSecretResult keeps the wrapped materialiser's own result observer.
func (materialiser *Materialiser) ObserveSecretResult(ctx context.Context, tx pgx.Tx, result command.SecretResult) error {
	if observer, ok := materialiser.fallback.(command.SecretResultObserver); ok {
		return observer.ObserveSecretResult(ctx, tx, result)
	}
	return nil
}
