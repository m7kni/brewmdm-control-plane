package appinstall

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrAgentUnavailable = errors.New("agent package declaration unavailable")
	// ErrAgentConflict distinguishes an inconsistent version or package tuple.
	ErrAgentConflict = errors.New("agent package version and material conflict")
	// ErrAgentRetryUnconfirmed means the current attempt is not known to have failed.
	ErrAgentRetryUnconfirmed = errors.New("current agent package installation failure not confirmed")
)

// AgentPackageDeclarations joins the caller-owned delivery transaction. The
// runtime injects the concrete DDM adapter, avoiding a dependency cycle through
// the imperative command result consumer.
type AgentPackageDeclarations interface {
	SaveAgentPackageTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment, delivery uuid.UUID, selectPredecessor func() (uuid.UUID, error), manifestURL string) (uuid.UUID, error)
}

// WithAgentPackageDeclarations is initialization-only. It does not enable DDM
// or select a route; both require the enrolled device's persisted evidence.
func (service *Service) WithAgentPackageDeclarations(adapter AgentPackageDeclarations) *Service {
	service.agentDeclarations = adapter
	return service
}

// AgentDelivery records asserted operator purpose, not verified package identity
// or an observation that the agent is installed. References are route-tagged.
type AgentDelivery struct {
	ID               string    `json:"id"`
	Route            string    `json:"route"`
	CommandUUID      *string   `json:"commandUuid"`
	DeclarationID    *string   `json:"declarationId"`
	ManifestURL      string    `json:"manifestUrl"`
	BundleIdentifier string    `json:"bundleIdentifier"`
	ExpectedVersion  string    `json:"expectedVersion"`
	State            string    `json:"state"`
	RequestedAt      time.Time `json:"requestedAt"`
}

// CreateAgent is the trusted operator's explicit assertion of agent purpose.
// Package material and verification target remain operator supplied. Neither a
// bundle name nor a package URL can cause generic Create calls to use this path.
func (service *Service) CreateAgent(ctx context.Context, session auth.Session, input Input) (AgentDelivery, error) {
	var result AgentDelivery
	if _, err := service.create(ctx, session, input, &result); err != nil {
		return AgentDelivery{}, err
	}
	return result, nil
}

func agentResult(delivery Delivery, route string, commandUUID, declarationID *string) AgentDelivery {
	return AgentDelivery{ID: delivery.ID, Route: route, CommandUUID: commandUUID, DeclarationID: declarationID, ManifestURL: delivery.ManifestURL, BundleIdentifier: delivery.BundleIdentifier, ExpectedVersion: delivery.ExpectedVersion, State: delivery.State, RequestedAt: delivery.RequestedAt}
}

// The canonical target is necessary but its retained supervision value alone
// is not a current-generation witness. Require the device-channel query result
// which projected that value to retain its queue custody. Authenticate clears
// that queue and its cascading results, while historical inventory is retained.
// This check runs under the same channel/lifecycle scope as the delivery write.
func requireAgentEvidence(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, target mdmschema.Target) (uuid.UUID, error) {
	if target.OS != "macOS" || target.Channel != "device" || target.Scope != "system" || !target.SupervisionKnown {
		return uuid.Nil, ErrInvalidDelivery
	}
	var generation pgtype.UUID
	var witnessed bool
	err := tx.QueryRow(ctx, `SELECT device.authentication_generation, EXISTS(
 SELECT 1 FROM mdm_inventory_facts fact
 JOIN mdm_enrolment_queue queue ON queue.enrolment_id=fact.enrolment_id AND queue.command_id=fact.command_id
 JOIN mdm_command_results result ON result.queue_id=queue.id AND result.command_id=fact.command_id AND result.enrolment_id=fact.enrolment_id
 WHERE fact.enrolment_id=enrolment.id AND fact.request_type='DeviceInformation'
 AND fact.path='DeviceInformation/QueryResponses/IsSupervised' AND fact.value=to_jsonb(enrolment.supervised)
 AND queue.state='acknowledged' AND result.status='Acknowledged')
 FROM mdm_enrolments enrolment JOIN mdm_devices device USING(device_channel_id) WHERE enrolment.id=$1`, enrolment).Scan(&generation, &witnessed)
	if err != nil {
		return uuid.Nil, err
	}
	if !generation.Valid || !witnessed {
		return uuid.Nil, ErrAgentUnavailable
	}
	if target.Supervised {
		if err := mdmschema.Validate(mdmschema.FamilyDeclaration, "com.apple.configuration.package", target); err != nil {
			return uuid.Nil, ErrInvalidDelivery
		}
	}
	return uuid.UUID(generation.Bytes), nil
}

// createNativeAgentTx publishes one agent delivery's declaration pair. A nil
// session is the release of a held request, which was audited when it was made
// and whose authority the release checks; useID is the agent credential use that
// made it.
func (service *Service) createNativeAgentTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session *auth.Session, input Input, id, generation uuid.UUID, manifestURL string, manifest, chunksJSON []byte, useID *uuid.UUID, result *AgentDelivery) error {
	enrolment := uuid.MustParse(input.EnrolmentID)
	if service.agentDeclarations == nil {
		return ErrAgentUnavailable
	}
	var predecessor uuid.UUID
	declarationID, err := service.agentDeclarations.SaveAgentPackageTx(ctx, tx, scope, enrolment, id, func() (uuid.UUID, error) {
		var err error
		predecessor, err = agentPackagePredecessor(ctx, tx, enrolment, generation, input, chunksJSON)
		return predecessor, err
	}, manifestURL)
	if err != nil {
		if errors.Is(err, mdmboundary.ErrAgentPackagePredecessor) || errors.Is(err, ErrAgentConflict) || errors.Is(err, ErrAgentRetryUnconfirmed) {
			return err
		}
		return errors.Join(ErrAgentUnavailable, err)
	}
	// Declaration/manifest locks may have waited. Re-prove fresh capability before
	// committing either the desired state or the immutable delivery material.
	var authErr error
	if session != nil {
		authErr = requireCreateAuthority(ctx, tx, *session, authz.SoftwareManage)
	}
	if authErr != nil {
		return authErr
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if predecessor != uuid.Nil {
		updated, err := tx.Exec(ctx, `UPDATE mdm_agent_package_deliveries SET superseded_at=$1
 WHERE id=$2 AND enrolment_id=$3 AND bundle_identifier=$4 AND route='declaration' AND superseded_at IS NULL`, now, predecessor, enrolment, input.BundleIdentifier)
		if err != nil {
			return err
		}
		if updated.RowsAffected() != 1 {
			return mdmboundary.ErrAgentPackagePredecessor
		}
	}
	if err := insertAgentDelivery(ctx, tx, useID, input, id, generation, "declaration", nil, &declarationID, manifestURL, manifest, chunksJSON, now); err != nil {
		return err
	}
	declaration := declarationID.String()
	*result = agentResult(Delivery{ID: id.String(), ManifestURL: manifestURL, BundleIdentifier: input.BundleIdentifier, ExpectedVersion: input.ExpectedVersion, State: "declared", RequestedAt: now.UTC()}, "declaration", nil, &declaration)
	return nil
}

// The caller holds the target mutation scope, including the locks used by
// status ingestion and authentication. Historical failures cannot admit retries.
// A different generation with fresh authority can assign the same material anew.
func agentPackagePredecessor(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID, input Input, chunksJSON []byte) (uuid.UUID, error) {
	var id, priorGeneration uuid.UUID
	var sameVersion, sameDigest, sameMaterial bool
	err := tx.QueryRow(ctx, `SELECT id, authentication_generation, expected_version=$3, package_sha256=$4,
 package_url=$5 AND package_size=$6 AND COALESCE(chunk_size,0)=$7 AND chunk_sha256s=$8::jsonb
 FROM mdm_agent_package_deliveries
 WHERE enrolment_id=$1 AND bundle_identifier=$2 AND route='declaration' AND superseded_at IS NULL`,
		enrolment, input.BundleIdentifier, input.ExpectedVersion, input.Package.SHA256[:], input.Package.URL, input.Package.Size, input.Package.ChunkSize, chunksJSON).
		Scan(&id, &priorGeneration, &sameVersion, &sameDigest, &sameMaterial)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, err
	}
	if sameVersion != sameDigest || sameDigest && !sameMaterial {
		return uuid.Nil, ErrAgentConflict
	}
	if sameDigest && priorGeneration == generation {
		status, err := ReadSelectedAgentPackage(ctx, tx, id, enrolment)
		if err != nil {
			return uuid.Nil, err
		}
		if status == nil {
			return uuid.Nil, mdmboundary.ErrAgentPackagePredecessor
		}
		if !status.IntentCurrent || status.ReportID == nil || status.PackageState == nil || *status.PackageState != "failed" {
			return uuid.Nil, ErrAgentRetryUnconfirmed
		}
	}
	return id, nil
}

func insertAgentDelivery(ctx context.Context, tx pgx.Tx, useID *uuid.UUID, input Input, id, generation uuid.UUID, route string, enterprise, declaration *uuid.UUID, manifestURL string, manifest, chunksJSON []byte, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_agent_package_deliveries(id,enrolment_id,authentication_generation,route,enterprise_delivery_id,declaration_id,manifest_url,manifest,package_url,package_sha256,package_size,chunk_size,chunk_sha256s,bundle_identifier,expected_version,requested_at,agent_use_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULLIF($12,0),$13::jsonb,$14,$15,$16,$17)`, id, uuid.MustParse(input.EnrolmentID), generation, route, enterprise, declaration, manifestURL, manifest, input.Package.URL, input.Package.SHA256[:], input.Package.Size, input.Package.ChunkSize, chunksJSON, input.BundleIdentifier, input.ExpectedVersion, now, useID)
	return err
}
