package agentrollout

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/micromdm/plist"
)

// The trust profile tells the agent, through MDM, which server and which policy
// signing key to accept. MDM does not use that key, so a stolen key cannot
// change what the profile says. It holds only public facts, stays on the Mac
// after the agent enrols, and is separate from the enrolment profile, which is
// removed.
const (
	trustProfileIdentifier = "app.brewmdm.agent-trust"
	trustProfileUUID       = "3D7B0B60-5C1F-4E0B-9B43-7C0E5B0F2A19"
)

// trustDomains names the managed preferences domain and payload of each agent
// build. Every Mac gets both: the profile can arrive before the agent does.
var trustDomains = []struct{ variant, domain, uuid string }{
	{string(updatevariant.Production), "app.brewmdm.agent-trust", "8A4C6E1D-0F52-4B7A-A2D8-51E3C97B6F04"},
	{string(updatevariant.Test), "uk.brewmdm.agent-trust", "C15F9A7E-6B38-4D21-8E90-2F4A7D6C3B58"},
}

type trustPin struct {
	instance  uuid.UUID
	origin    string
	epoch     int64
	publicKey []byte
}

func trustProfile(pin trustPin) ([]byte, error) {
	payloads := make([]any, 0, len(trustDomains))
	for _, build := range trustDomains {
		payloads = append(payloads, map[string]any{
			"PayloadType": build.domain, "PayloadVersion": 1,
			"PayloadIdentifier": trustProfileIdentifier + "." + build.variant, "PayloadUUID": build.uuid,
			"PayloadDisplayName": "BrewMDM agent trust",
			"PolicyTrust": map[string]any{
				"schemaVersion": 1, "instanceId": pin.instance.String(), "origin": pin.origin,
				"keyEpoch": pin.epoch, "publicKey": base64.RawURLEncoding.EncodeToString(pin.publicKey),
			},
		})
	}
	return plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadScope": "System",
		"PayloadIdentifier": trustProfileIdentifier, "PayloadUUID": trustProfileUUID,
		"PayloadDisplayName": "BrewMDM agent trust",
		"PayloadDescription": "Tells the BrewMDM agent which server and policy key to trust.",
		"PayloadContent":     payloads,
	})
}

// readTrustPin returns false before the first enrolment creates a key, or
// before the server has an agent origin.
func readTrustPin(ctx context.Context, tx pgx.Tx) (trustPin, bool, error) {
	var pin trustPin
	err := tx.QueryRow(ctx, `SELECT identity.instance_id,identity.agent_origin,root.epoch,root.public_key
 FROM brewmdm_instance_identity identity JOIN policy_signing_roots root ON root.instance_id=identity.instance_id AND root.state='active'
 WHERE identity.singleton AND identity.agent_origin IS NOT NULL`).Scan(&pin.instance, &pin.origin, &pin.epoch, &pin.publicKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return trustPin{}, false, nil
	}
	return pin, err == nil, err
}

// trustDueSQL selects Macs that have an agent, are to get one or ever got the
// profile, and have not been sent the one whose digest is $2 since they last
// enrolled in MDM. A Mac that has a pin must hear of every change of key, also
// after it leaves the rollout: with an old pin it would refuse new policy. A
// command that failed or ran out is sent again after $3 seconds. A command that
// retention removed had been answered.
const trustDueSQL = ` FROM mdm_enrolments e
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 WHERE ` + activeEnrolmentSQL + ` AND d.platform='macos' AND d.authentication_generation IS NOT NULL AND (rights.rights_mask & $1::bigint)=$1
 AND (EXISTS (SELECT 1 FROM mdm_agent_device_correlations link JOIN managed_endpoints agent ON agent.id=link.agent_device_id
   WHERE link.device_channel_id=e.device_channel_id AND link.status='verified' AND agent.status='active')
  OR ` + runtimesettings.AgentRolloutCoversEnrolmentSQL + `
  OR EXISTS (SELECT 1 FROM mdm_agent_trust_deliveries pinned WHERE pinned.enrolment_id=e.id))
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_trust_deliveries sent
  LEFT JOIN mdm_enrolment_queue queue ON queue.id=sent.queue_id
  LEFT JOIN mdm_commands command ON command.id=queue.command_id
  WHERE sent.enrolment_id=e.id AND sent.authentication_generation=d.authentication_generation AND sent.profile_digest=$2::bytea
  AND (queue.id IS NULL OR queue.state='acknowledged'
   OR (queue.state IN ('queued','in_flight') AND command.expires_at>clock_timestamp())
   OR sent.sent_at>clock_timestamp()-make_interval(secs=>$3)))`

const trustDuePageSQL = `SELECT e.id,e.id,e.device_channel_id` + trustDueSQL + ` AND e.id>$4 ORDER BY e.id LIMIT $5`

const trustDueEnrolmentSQL = `SELECT d.authentication_generation` + trustDueSQL + ` AND e.id=$4`

const recordTrustSQL = `INSERT INTO mdm_agent_trust_deliveries(enrolment_id,authentication_generation,profile_digest,signing_epoch,queue_id,sent_at)
 SELECT $1,$2,$3,$4,queue.id,$6 FROM mdm_enrolment_queue queue WHERE queue.enrolment_id=$1 AND queue.command_id=$5
 ON CONFLICT (enrolment_id) DO UPDATE SET authentication_generation=excluded.authentication_generation,profile_digest=excluded.profile_digest,
  signing_epoch=excluded.signing_epoch,queue_id=excluded.queue_id,sent_at=excluded.sent_at`

// sweepTrust sends the trust profile to every Mac that is due it.
func (service *Service) sweepTrust(ctx context.Context) error {
	right, err := installRight()
	if err != nil {
		return err
	}
	var digest [sha256.Size]byte
	var ready bool
	if err := store.WithTx(ctx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		pin, found, err := readTrustPin(ctx, tx)
		if err != nil || !found {
			return err
		}
		profile, err := trustProfile(pin)
		digest, ready = sha256.Sum256(profile), err == nil
		return err
	}); err != nil || !ready {
		return err
	}
	return service.eachMac(ctx, func(cursor uuid.UUID) (pgx.Rows, error) {
		return service.pool.Query(ctx, trustDuePageSQL, right, digest[:], service.limits.TrustRetryAfterSeconds, cursor, service.limits.SweepEnrolments)
	}, func(ctx context.Context, tx pgx.Tx, mac sweepItem) error {
		return service.sendTrust(ctx, tx, mac.enrolment)
	})
}

// sendTrust queues the trust profile for one Mac if it is due. The caller holds
// the Mac's locks.
func (service *Service) sendTrust(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	pin, ready, err := readTrustPin(ctx, tx)
	if err != nil || !ready {
		return err
	}
	profile, err := trustProfile(pin)
	if err != nil {
		return err
	}
	right, err := installRight()
	if err != nil {
		return err
	}
	digest := sha256.Sum256(profile)
	var generation uuid.UUID
	err = tx.QueryRow(ctx, trustDueEnrolmentSQL, right, digest[:], service.limits.TrustRetryAfterSeconds, enrolment).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	id := uuid.New()
	raw, err := installProfileCommand(id.String(), profile)
	if err != nil {
		return err
	}
	if err := service.queueCommand(ctx, tx, id, enrolment, "InstallProfile", raw, now); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, recordTrustSQL, enrolment, generation, digest[:], pin.epoch, id, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return nil
}

// TrustProfile returns the profile the server sends, for Macs that another
// management server manages. It needs policy.read. ErrUnavailable means there is
// no key yet.
func (service *Service) TrustProfile(ctx context.Context, session auth.Session) ([]byte, error) {
	var profile []byte
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.PolicyRead); err != nil {
			return err
		}
		pin, ready, err := readTrustPin(ctx, tx)
		if err != nil {
			return err
		}
		if !ready {
			return ErrUnavailable
		}
		profile, err = trustProfile(pin)
		return err
	})
	return profile, err
}
