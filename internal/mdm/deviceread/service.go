package deviceread

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/actorname"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefactsrecord"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var (
	ErrForbidden    = errors.New("MDM device read is forbidden")
	ErrNotFound     = errors.New("MDM device read is not found")
	ErrInvalidInput = errors.New("MDM device read is invalid")
	ErrUnavailable  = errors.New("MDM device read is unavailable")
)

// Correlation is the only relationship between a device-channel record and an
// agent endpoint. It is an attributed observation, never an ownership join.
type Correlation struct {
	Status      string              `json:"status"`
	Confidence  string              `json:"confidence"`
	Evidence    CorrelationEvidence `json:"evidence"`
	EvaluatedAt time.Time           `json:"evaluatedAt"`
}

// CorrelationEvidence explains the kind of evidence considered without
// exposing device channel identifiers, UUIDs, serials, or credential material.
type CorrelationEvidence struct {
	Basis string `json:"basis"`
	Tuple string `json:"tuple"`
}

type MDMSource struct {
	Status            string                 `json:"status"`
	ModelIdentifier   *string                `json:"modelIdentifier"`
	OperatingSystem   *string                `json:"operatingSystem"`
	OSVersion         *string                `json:"osVersion"`
	SupportFlags      []EnrolmentSupportFlag `json:"supportFlags"`
	Correlation       *Correlation           `json:"correlation"`
	Profiles          MDMProfiles            `json:"profiles"`
	Declarative       MDMDeclarative         `json:"declarative"`
	FileVault         *filevault.Verdict     `json:"fileVault"`
	FileVaultRotation *FileVaultRotation     `json:"fileVaultRotation,omitempty"`
	// SetupAssistantRelease is present only when the remote-operations route
	// is composed and the reader is a fresh native Owner.
	SetupAssistantRelease *SetupAssistantRelease `json:"setupAssistantRelease,omitempty"`
	// LockState is present only for an observed device channel. Recovery Lock
	// and Activation Lock are reported separately.
	LockState *LockState `json:"lockState,omitempty"`
	// Only a browser session that can confirm the link gets a target.
	SuggestedDeviceChannelID string `json:"suggestedDeviceChannelId,omitempty"`
	ConflictingReport        bool   `json:"conflictingReport,omitempty"`
	// CorrelationAuthor is not populated for a scoped read token.
	CorrelationAuthor *secrettarget.CorrelationAuthor `json:"correlationAuthor,omitempty"`
}

type EnrolmentSupportFlag struct {
	Code             string `json:"code"`
	MinimumOSVersion string `json:"minimumOSVersion"`
}

type AgentSource struct {
	ObservationID string              `json:"observationId"`
	CollectedAt   time.Time           `json:"collectedAt"`
	AcceptedAt    time.Time           `json:"acceptedAt"`
	Profiles      Profiles            `json:"profiles"`
	PrivacyGrants DaemonPrivacyGrants `json:"privacyGrants"`
}

type Device struct {
	DeviceID string       `json:"deviceId"`
	Agent    *AgentSource `json:"agent"`
	MDM      MDMSource    `json:"mdm"`
}

type UncorrelatedEnrolment struct {
	ModelIdentifier *string                `json:"modelIdentifier"`
	OperatingSystem *string                `json:"operatingSystem"`
	OSVersion       *string                `json:"osVersion"`
	SupportFlags    []EnrolmentSupportFlag `json:"supportFlags"`
	Correlation     Correlation            `json:"correlation"`
}

type Service struct {
	maintenanceRetries func(string) []string
	pool               *pgxpool.Pool
	enrolmentIdentity  ProfileIdentity
	maximumItems       uint64
	inventoryRuntime   bool
	declarativeRuntime bool
	lostModeRuntime    bool
	// settingsCommandsRuntime: the iOS Settings commands route is composed.
	settingsCommandsRuntime bool
	destructiveRuntime      bool
	userEnrolment           bool
}

// WithMaintenanceRetries adds the local worker's outstanding retries to
// each authorised channel, separately from device-reported evidence.
func (service *Service) WithMaintenanceRetries(read func(string) []string) {
	service.maintenanceRetries = read
}

func (service *Service) attachRetries(channel *MDMDeclarativeChannel) {
	if service.maintenanceRetries != nil {
		channel.MaintenanceRetries = service.maintenanceRetries(channel.EnrolmentID)
	}
}

func NewService(pool *pgxpool.Pool, enrolmentIdentity ProfileIdentity, maximumItems uint64) (*Service, error) {
	if pool == nil || enrolmentIdentity.Identifier == "" || !canonicalUUID(enrolmentIdentity.UUID) || maximumItems == 0 || maximumItems >= uint64(math.MaxInt32) {
		return nil, ErrInvalidInput
	}
	return &Service{pool: pool, enrolmentIdentity: enrolmentIdentity, maximumItems: maximumItems}, nil
}

// NewServiceWithUserEnrolment also resolves custody from profiles issued by the
// public enrolment page.
func NewServiceWithUserEnrolment(pool *pgxpool.Pool, identity ProfileIdentity, maximumItems uint64) (*Service, error) {
	service, err := NewService(pool, identity, maximumItems)
	if err != nil {
		return nil, err
	}
	service.userEnrolment = true
	return service, nil
}

// Device reads current endpoint facts and their latest independently evaluated
// MDM correlation. It cannot create a correlation or mutate endpoint state.
func (service *Service) Device(ctx context.Context, session auth.Session, deviceID string) (Device, error) {
	return service.DeviceWithFileVaultRotation(ctx, session, deviceID, false)
}

// DeviceWithFileVaultRotation adds advisory read-only action metadata only when
// the application has composed the existing rotation route. The mutation still
// re-proves all authority and eligibility under its own locks.
func (service *Service) DeviceWithFileVaultRotation(ctx context.Context, session auth.Session, deviceID string, enabled bool) (Device, error) {
	return service.DeviceWithActions(ctx, session, deviceID, DeviceActions{FileVaultRotation: enabled})
}

// DeviceActions names the composed Owner routes whose advisory metadata the
// device read adds.
type DeviceActions struct {
	FileVaultRotation     bool
	SetupAssistantRelease bool
}

// DeviceWithActions is Device plus the advisory metadata of each composed
// Owner route in actions.
func (service *Service) DeviceWithActions(ctx context.Context, session auth.Session, deviceID string, actions DeviceActions) (Device, error) {
	enabled := actions.FileVaultRotation
	device, err := parseUUID(deviceID)
	if err != nil {
		return Device{}, ErrInvalidInput
	}
	result := Device{DeviceID: device.String(), MDM: MDMSource{Status: "unavailable", SupportFlags: []EnrolmentSupportFlag{}, Profiles: MDMProfiles{Status: ProfileCollectionUnavailable, Items: []MDMProfile{}}, Declarative: MDMDeclarative{Status: "unavailable", Channels: []MDMDeclarativeChannel{}}}}
	err = service.withFleetRead(ctx, session, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, actor, auth.CapabilityOperation("mdm.deviceread.device", authz.FleetRead),
			devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result == auth.Invisible {
			return ErrNotFound
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, decision.Qualified)
		if err != nil {
			return ErrUnavailable
		}
		scoped := restricted || devicescope.Narrowed(ctx)
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM managed_endpoints WHERE id = $1)`, device).Scan(&exists); err != nil {
			return ErrUnavailable
		}
		if !exists {
			return ErrNotFound
		}
		var observationID uuid.UUID
		var raw json.RawMessage
		var collectedAt, acceptedAt time.Time
		var facts *devicefactsrecord.Common
		var platform *string
		err := tx.QueryRow(ctx, `
			SELECT observation.id, observation.collected_at, observation.accepted_at, observation.facts, endpoint.platform
			FROM device_fact_heads AS head
			JOIN device_fact_observations AS observation ON observation.id = head.observation_id
			JOIN managed_endpoints AS endpoint ON endpoint.id = head.device_id
			WHERE head.device_id = $1 AND endpoint.platform IS DISTINCT FROM 'linux'`, device).Scan(&observationID, &collectedAt, &acceptedAt, &raw, &platform)
		if err == nil {
			record, decodeErr := devicefactsrecord.Decode(raw)
			if decodeErr != nil {
				return ErrUnavailable
			}
			if common, ok := record.Common(); ok && record.AllowsEndpointPlatform(platform) {
				facts = &common
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		var channelID, status, confidence string
		var evidenceRaw json.RawMessage
		var evidenceDigest []byte
		var evaluatedAt time.Time
		correlations, queryErr := tx.Query(ctx, `
			SELECT correlation.device_channel_id, correlation.status, correlation.confidence, correlation.evidence, correlation.evidence_digest, correlation.evaluated_at,
			       mdm_device.model_identifier, mdm_device.operating_system, mdm_device.os_version
			FROM mdm_agent_device_correlations AS correlation
			JOIN mdm_devices AS mdm_device ON mdm_device.device_channel_id = correlation.device_channel_id
			WHERE correlation.agent_device_id = $1
			  AND (correlation.status = 'verified' OR NOT $2)
			ORDER BY correlation.evaluated_at DESC, correlation.device_channel_id
			LIMIT 2`, device, scoped)
		if queryErr != nil {
			return ErrUnavailable
		}
		defer correlations.Close()
		correlationCount := 0
		for correlations.Next() {
			correlationCount++
			if correlationCount > 1 || correlations.Scan(&channelID, &status, &confidence, &evidenceRaw, &evidenceDigest, &evaluatedAt,
				&result.MDM.ModelIdentifier, &result.MDM.OperatingSystem, &result.MDM.OSVersion) != nil {
				return ErrUnavailable
			}
		}
		if correlations.Err() != nil {
			return ErrUnavailable
		}
		if correlationCount == 0 {
			if facts != nil {
				result.Agent = agentSource(observationID, collectedAt, acceptedAt, facts, nil, service.enrolmentIdentity)
				if serial := facts.Hardware.SerialNumber; serial != nil && strings.TrimSpace(*serial) != "" && !scoped {
					if err := tx.QueryRow(ctx, `SELECT EXISTS (
                        SELECT 1 FROM mdm_devices d JOIN mdm_agent_device_correlations c USING(device_channel_id)
                        WHERE c.status='verified' AND c.agent_device_id<>$1 AND upper(btrim(d.serial_number))=upper(btrim($2))
                    )`, device, *serial).Scan(&result.MDM.ConflictingReport); err != nil {
						return ErrUnavailable
					}
				}
			}
			return nil
		}
		evidence, evidenceErr := decodeCorrelationEvidence(evidenceRaw, evidenceDigest)
		if !validCorrelation(status, confidence) {
			return ErrUnavailable
		}
		if evidenceErr != nil {
			// The signed reader link has no identity tuple to disclose. Only
			// accept its private marker against the current association.
			links, err := readerCorrelations(ctx, tx, &device, 1)
			if err != nil || status != mdm.CorrelationVerified || links[device].paired != channelID {
				return ErrUnavailable
			}
			evidence = CorrelationEvidence{Basis: "current-correlation-evaluation", Tuple: "unavailable"}
		}
		if status == mdm.CorrelationHigh && session.ReadGrant == nil && session.AgentGrant == nil {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.DeviceGroupsManage); err == nil {
				result.MDM.SuggestedDeviceChannelID = channelID
			} else if !errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrUnavailable
			}
		}
		result.MDM.Status = "observed"
		result.MDM.SupportFlags = enrolmentSupportFlags(result.MDM.OperatingSystem, result.MDM.OSVersion)
		result.MDM.Correlation = &Correlation{Status: status, Confidence: confidence, Evidence: evidence, EvaluatedAt: evaluatedAt.UTC()}
		if session.ReadGrant == nil {
			result.MDM.CorrelationAuthor, err = secrettarget.ReadCorrelationAuthor(ctx, tx, channelID, device)
			if err != nil {
				return ErrUnavailable
			}
		}
		uploaded, queryErr := profileIdentities(ctx, tx, channelID, service.maximumItems)
		if queryErr != nil {
			return queryErr
		}
		profiles, queryErr := readMDMProfiles(ctx, tx, channelID)
		if queryErr != nil {
			return queryErr
		}
		declarativeState, queryErr := readMDMDeclarative(ctx, tx, channelID, service.maximumItems)
		if queryErr != nil {
			return queryErr
		}
		result.MDM.Profiles = ProjectMDMProfiles(profiles, uploaded, service.enrolmentIdentity)
		for i := range declarativeState.Channels {
			service.attachRetries(&declarativeState.Channels[i])
		}
		result.MDM.Declarative = declarativeState
		verdict, verdictErr := filevault.ReadVerdict(ctx, tx, channelID, time.Now().UTC())
		if verdictErr != nil {
			return ErrUnavailable
		}
		result.MDM.FileVault = &verdict
		if enabled && status == mdm.CorrelationVerified {
			result.MDM.FileVaultRotation, err = readFileVaultRotation(ctx, tx, session, channelID, verdict)
			if err != nil {
				return ErrUnavailable
			}
		}
		if actions.SetupAssistantRelease && status == mdm.CorrelationVerified {
			result.MDM.SetupAssistantRelease, err = readSetupAssistantRelease(ctx, tx, session, channelID)
			if err != nil {
				return ErrUnavailable
			}
		}
		lockState, lockErr := readLockState(ctx, tx, channelID)
		if lockErr != nil {
			return lockErr
		}
		result.MDM.LockState = &lockState
		for index := range result.MDM.Declarative.Channels {
			channel := &result.MDM.Declarative.Channels[index]
			channel.EnabledByDisplayName, err = declarativeActorName(ctx, tx, channel.EnabledBy)
			if err != nil {
				return ErrUnavailable
			}
		}
		if facts != nil {
			result.Agent = agentSource(observationID, collectedAt, acceptedAt, facts, uploaded, service.enrolmentIdentity)
		}
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	return result, nil
}

func (service *Service) Uncorrelated(ctx context.Context, session auth.Session) ([]UncorrelatedEnrolment, error) {
	result := []UncorrelatedEnrolment{}
	err := service.withFleetRead(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT mdm_device.model_identifier, mdm_device.operating_system, mdm_device.os_version,
			       correlation.status, correlation.confidence, correlation.evidence, correlation.evidence_digest, correlation.evaluated_at
			FROM mdm_agent_device_correlations AS correlation
			JOIN mdm_devices AS mdm_device ON mdm_device.device_channel_id = correlation.device_channel_id
			WHERE correlation.status IN ('uncorrelated', 'conflict')
			  AND NOT EXISTS (SELECT 1 FROM mdm_enrolments ue WHERE ue.device_channel_id = correlation.device_channel_id AND ue.enrolment_type IN ('user-enrollment-device', 'user-enrollment'))
			ORDER BY correlation.evaluated_at DESC, mdm_device.model_identifier NULLS LAST
			LIMIT $1`, service.maximumItems+1)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item UncorrelatedEnrolment
			var evidenceRaw json.RawMessage
			var evidenceDigest []byte
			if err := rows.Scan(&item.ModelIdentifier, &item.OperatingSystem, &item.OSVersion, &item.Correlation.Status, &item.Correlation.Confidence, &evidenceRaw, &evidenceDigest, &item.Correlation.EvaluatedAt); err != nil || !validCorrelation(item.Correlation.Status, item.Correlation.Confidence) {
				return ErrUnavailable
			}
			evidence, evidenceErr := decodeCorrelationEvidence(evidenceRaw, evidenceDigest)
			if evidenceErr != nil {
				return ErrUnavailable
			}
			item.Correlation.Evidence = evidence
			item.Correlation.EvaluatedAt = item.Correlation.EvaluatedAt.UTC()
			item.SupportFlags = enrolmentSupportFlags(item.OperatingSystem, item.OSVersion)
			result = append(result, item)
		}
		if err := rows.Err(); err != nil {
			return ErrUnavailable
		}
		if uint64(len(result)) > service.maximumItems {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func enrolmentSupportFlags(operatingSystem, osVersion *string) []EnrolmentSupportFlag {
	flags := []EnrolmentSupportFlag{}
	if operatingSystem == nil || osVersion == nil || !strings.EqualFold(strings.TrimSpace(*operatingSystem), "macos") {
		return flags
	}
	components := strings.Split(strings.TrimSpace(*osVersion), ".")
	for _, component := range components {
		if component == "" || strings.IndexFunc(component, func(character rune) bool { return character < '0' || character > '9' }) >= 0 {
			return flags
		}
	}
	major, err := strconv.Atoi(components[0])
	if err != nil || major < 0 || major >= 27 {
		return flags
	}
	return append(flags, EnrolmentSupportFlag{Code: "unsupported_os_floor", MinimumOSVersion: "27.0"})
}

// Reconcile evaluates the current complete MDM and agent snapshots. It is a
// controlled scheduler operation, never an HTTP read side effect.
//
// The correlation write references managed_endpoints, and an enrolled agent
// updates that same row on every poll, so this pass competes with live agent
// traffic. Under repeatable read, stage raised SQLSTATE 40001 there
// three times on 2026-09-06, each time naming the foreign-key check on
// managed_endpoints, and each failure ended the whole process: the maintenance
// runner treats any returned error as fatal. A lost race is retriable and must
// not leave this pass. See BMC-0187 for the supervision half.
func (service *Service) Reconcile(ctx context.Context) error {
	if service == nil || service.pool == nil || ctx == nil {
		return ErrUnavailable
	}
	for attempt := 0; attempt < reconcileAttempts; attempt++ {
		err := service.reconcileOnce(ctx)
		if err == nil {
			return nil
		}
		if !retriableConcurrencyFailure(err) {
			return err
		}
		if attempt+1 == reconcileAttempts {
			if errors.Is(err, errRaced) {
				// Other writers kept changing or holding the targets. Nothing was
				// written, and the next scheduled pass recomputes from fresh rows.
				return nil
			}
			return ErrUnavailable
		}
	}
	return ErrUnavailable
}

// reconcileAttempts bounds the retry budget for one pass, so a database that
// is genuinely unavailable still surfaces rather than looping.
const reconcileAttempts = 3

// errRetriableConcurrency marks a lost concurrency race without projecting the
// underlying database error out of this package.
var errRetriableConcurrency = errors.New("MDM device read lost a concurrency race")

// errRaced marks a pass that another writer invalidated: a held channel or
// correlation row, a vanished endpoint, a changed recompute or a row moved
// under the write. It only means someone else was writing, so a race that
// outlasts the immediate retries defers the pass. PostgreSQL serialization
// failures and deadlocks keep the existing budget and still surface: under
// READ COMMITTED they indicate a lock-order fault, not ordinary churn.
var errRaced = errors.Join(errRetriableConcurrency, errors.New("MDM correlation pass was raced"))

// retriableConcurrencyFailure reports a serialization failure or a deadlock,
// both of which succeed on a fresh snapshot. A commit-time failure arrives
// still carrying its PostgreSQL error; a failure inside the transaction
// arrives as the sentinel.
func retriableConcurrencyFailure(err error) bool {
	if errors.Is(err, errRetriableConcurrency) {
		return true
	}
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && (postgresError.Code == "40001" || postgresError.Code == "40P01")
}

// readerCorrelations returns reserved endpoints with a current observation or
// correlation. Keep withdrawn endpoints in the tuple ambiguity calculation but
// never automatically relink them, even when their facts arrive later. Only a
// manual bind newer than any withdrawal links one again.
func readerCorrelations(ctx context.Context, tx pgx.Tx, device *uuid.UUID, limit uint64) (map[uuid.UUID]readerLink, error) {
	rows, err := tx.Query(ctx, `SELECT c.reserved_device_id,coalesce((
 SELECT m.device_channel_id FROM mdm_agent_device_correlations m
 JOIN mdm_devices d ON d.device_channel_id=m.device_channel_id
 WHERE m.agent_device_id=c.reserved_device_id AND m.status='verified' AND m.confidence='verified'
 AND a.reader_withdrawn_at IS NULL AND m.evidence=jsonb_build_object('readerOccurrenceId',a.reader_occurrence_id)
 AND m.evidence_digest=sha256(convert_to(m.evidence::text,'UTF8'))
 AND EXISTS (SELECT FROM mdm_enrolments e WHERE e.device_channel_id=m.device_channel_id
 AND reader_pair_matches(c.reserved_device_id,e.id,d.authentication_generation))
 ),''),coalesce((
 SELECT r.device_channel_id FROM mdm_correlation_resolutions r
 WHERE r.agent_device_id=c.reserved_device_id AND r.resolution='bind'
 AND r.created_at>coalesce(a.reader_withdrawn_at,'-infinity')
 ORDER BY r.created_at DESC,r.id DESC LIMIT 1
 ),'') FROM device_enrollment_claims c JOIN device_enrollment_approvals a ON a.claim_id=c.id
 WHERE a.reader_occurrence_id IS NOT NULL AND ($1::uuid IS NULL OR c.reserved_device_id=$1)
 AND (EXISTS (SELECT FROM device_fact_heads h JOIN managed_endpoints ep ON ep.id=h.device_id
 WHERE h.device_id=c.reserved_device_id AND ep.status='active')
 OR EXISTS (SELECT FROM mdm_agent_device_correlations m WHERE m.agent_device_id=c.reserved_device_id)) LIMIT $2`, device, limit+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	links := map[uuid.UUID]readerLink{}
	for rows.Next() {
		var id uuid.UUID
		var link readerLink
		if rows.Scan(&id, &link.paired, &link.manual) != nil {
			return nil, ErrUnavailable
		}
		links[id] = link
	}
	if rows.Err() != nil || uint64(len(links)) > limit {
		return nil, ErrUnavailable
	}
	return links, nil
}

// readerLink holds the channels a reserved endpoint may keep. paired is set
// while its exact completed occurrence is live. manual is the channel of its
// newest manual bind made after any withdrawal; a later unbind of that channel
// still overrides it.
type readerLink struct {
	paired, manual string
}

type correlationChange struct {
	old, next mdm.AgentDeviceCorrelation
}

func (service *Service) correlationChanges(ctx context.Context, tx pgx.Tx, equivalent *[]mdm.AgentDeviceCorrelation) (map[string]correlationChange, error) {
	*equivalent = (*equivalent)[:0]
	mdmDevices, err := readMDMDevices(ctx, tx, service.maximumItems, nil)
	if err != nil {
		return nil, err
	}
	agents, err := readAgentDevices(ctx, tx, service.maximumItems, nil)
	if err != nil {
		return nil, err
	}
	bindings, current, decisions, err := readCorrelationGuards(ctx, tx, service.maximumItems)
	if err != nil {
		return nil, err
	}
	// Each of the two bounded input sets can contribute a reserved endpoint.
	readers, err := readerCorrelations(ctx, tx, nil, 2*service.maximumItems)
	if err != nil {
		return nil, err
	}
	results := mdm.CorrelateAgentDevices(mdmDevices, agents, bindings)
	var candidates map[string][]uuid.UUID
	for i := range results {
		result := &results[i]
		chosen, decided := decisions[result.DeviceChannelID]
		if !decided {
			continue
		}
		if chosen == uuid.Nil {
			// A rejection stays in effect until another explicit resolution.
			result.AgentDeviceID = uuid.Nil
			result.Status, result.Confidence = mdm.CorrelationUncorrelated, "none"
		} else if result.Status == mdm.CorrelationConflict {
			if candidates == nil {
				candidates = mdm.CorrelationCandidates(mdmDevices, agents)
			}
			if slices.Contains(candidates[result.DeviceChannelID], chosen) {
				result.AgentDeviceID = chosen
				result.Status, result.Confidence = mdm.CorrelationVerified, "verified"
			}
		}
	}
	ambiguousAgents := duplicateAgentResults(results)
	changes := map[string]correlationChange{}
	for index := range results {
		result := &results[index]
		if ambiguousAgents[result.AgentDeviceID] {
			result.AgentDeviceID = uuid.Nil
			result.Status, result.Confidence = mdm.CorrelationConflict, "none"
		}
		old := current[result.DeviceChannelID]
		if readers[old.AgentDeviceID].paired == result.DeviceChannelID {
			// This is not an equivalent tuple evaluation. Neither rewrite the
			// occurrence nor refresh its clock from an automatic pass.
			continue
		}
		// bindings holds the latest resolution of the channel, so a manual bind
		// that was since undone does not count.
		if link, reserved := readers[result.AgentDeviceID]; reserved &&
			(link.manual != result.DeviceChannelID || bindings[result.DeviceChannelID] != result.AgentDeviceID) {
			result.AgentDeviceID = uuid.Nil
			result.Status, result.Confidence = mdm.CorrelationUncorrelated, "none"
		}
		if old != *result {
			changes[result.DeviceChannelID] = correlationChange{old, *result}
		} else {
			*equivalent = append(*equivalent, *result)
		}
	}
	return changes, nil
}

// refreshEvaluations changes only the observation clock. Never promote or
// rebind here, and never wait for a competing writer while holding other
// targets. A skipped or changed row invalidates the evaluation.
func refreshEvaluations(ctx context.Context, tx pgx.Tx, equivalent []mdm.AgentDeviceCorrelation, now time.Time) error {
	if len(equivalent) == 0 {
		return nil
	}
	channels := make([]string, len(equivalent))
	statuses := make([]string, len(equivalent))
	agents := make([]pgtype.UUID, len(equivalent))
	for i, row := range equivalent {
		channels[i], statuses[i] = row.DeviceChannelID, row.Status
		agents[i] = pgtype.UUID{Bytes: row.AgentDeviceID, Valid: row.AgentDeviceID != uuid.Nil}
	}
	tag, err := tx.Exec(ctx, `WITH matching AS MATERIALIZED (
 SELECT c.id FROM mdm_agent_device_correlations c
 JOIN unnest($1::text[], $2::text[], $3::uuid[]) AS expected(channel,status,agent)
 ON c.device_channel_id=expected.channel AND c.status=expected.status
 AND c.agent_device_id IS NOT DISTINCT FROM expected.agent
 FOR UPDATE OF c SKIP LOCKED
 ) UPDATE mdm_agent_device_correlations c SET evaluated_at=GREATEST(c.evaluated_at,$4)
 FROM matching WHERE c.id=matching.id`, channels, statuses, agents, now.UTC())
	if err != nil {
		if retriableConcurrencyFailure(err) {
			return errRetriableConcurrency
		}
		return ErrUnavailable
	}
	if tag.RowsAffected() != int64(len(equivalent)) {
		return errRaced
	}
	return nil
}

func (service *Service) reconcileOnce(ctx context.Context) error {
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var equivalent []mdm.AgentDeviceCorrelation
		hints, err := service.correlationChanges(ctx, tx, &equivalent)
		if err != nil {
			return err
		}
		if len(hints) == 0 {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			return refreshEvaluations(ctx, tx, equivalent, now)
		}
		endpoints := map[uuid.UUID]bool{}
		channels := make([]string, 0, len(hints))
		for channel, change := range hints {
			channels = append(channels, channel)
			endpoints[change.old.AgentDeviceID] = true
			endpoints[change.next.AgentDeviceID] = true
		}
		delete(endpoints, uuid.Nil)
		if err := mdm.LockCorrelationTargets(ctx, tx, slices.Collect(maps.Keys(endpoints)), channels); err != nil {
			// Erasure can remove a proposed endpoint while we wait for its
			// row lock. Roll back and rediscover within the same attempt budget.
			if errors.Is(err, mdm.ErrTargetMutationSetChanged) || errors.Is(err, pgx.ErrNoRows) {
				return errRaced
			}
			if retriableConcurrencyFailure(err) {
				return errRetriableConcurrency
			}
			return ErrUnavailable
		}
		changes, err := service.correlationChanges(ctx, tx, &equivalent)
		if err != nil {
			return err
		}
		if !maps.Equal(changes, hints) {
			return errRaced
		}
		currentAgents, desiredAgents := map[string]uuid.UUID{}, map[string]uuid.UUID{}
		for channel, change := range changes {
			if change.old.AgentDeviceID != uuid.Nil {
				currentAgents[channel] = change.old.AgentDeviceID
			}
			if change.next.AgentDeviceID != uuid.Nil {
				desiredAgents[channel] = change.next.AgentDeviceID
			}
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := refreshEvaluations(ctx, tx, equivalent, now); err != nil {
			return err
		}
		// Only mappings whose desired agent changed or disappeared are cleared.
		// Stable foreign keys are refreshed below without assigning the FK column,
		// so an unchanged fleet does not repeat the endpoint KEY SHARE check.
		if err := clearCorrelationAgents(ctx, tx, now, currentAgents, desiredAgents); err != nil {
			return err
		}
		for _, channel := range channels {
			result := changes[channel].next
			_, encodedEvidence, digest, evidenceErr := correlationEvidence(result)
			if evidenceErr != nil {
				return ErrUnavailable
			}
			if currentAgentID, unchanged := currentAgents[result.DeviceChannelID]; unchanged && currentAgentID == result.AgentDeviceID {
				command, err := tx.Exec(ctx, `
					UPDATE mdm_agent_device_correlations
					SET status = $2, confidence = $3, evidence = $4::jsonb, evidence_digest = $5, evaluated_at = $6
					WHERE device_channel_id = $1 AND agent_device_id = $7`,
					result.DeviceChannelID, result.Status, result.Confidence, string(encodedEvidence), digest[:], now.UTC(), currentAgentID)
				if err == nil && command.RowsAffected() != 1 {
					// The locked row moved under this pass: recompute it later.
					return errRaced
				}
				if err != nil {
					if retriableConcurrencyFailure(err) {
						return errRetriableConcurrency
					}
					return ErrUnavailable
				}
				continue
			}
			var agentID any
			if result.AgentDeviceID != uuid.Nil {
				agentID = result.AgentDeviceID
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO mdm_agent_device_correlations
				(id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at)
				VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
				ON CONFLICT (device_channel_id) DO UPDATE SET
				agent_device_id = EXCLUDED.agent_device_id, status = EXCLUDED.status,
				confidence = EXCLUDED.confidence, evidence = EXCLUDED.evidence,
				evidence_digest = EXCLUDED.evidence_digest, evaluated_at = EXCLUDED.evaluated_at`,
				uuid.New(), result.DeviceChannelID, agentID, result.Status, result.Confidence, string(encodedEvidence), digest[:], now.UTC()); err != nil {
				if retriableConcurrencyFailure(err) {
					return errRetriableConcurrency
				}
				return ErrUnavailable
			}
		}
		return nil
	})
}

func (service *Service) withFleetRead(ctx context.Context, session auth.Session, action func(pgx.Tx) error) error {
	if service == nil || service.pool == nil || ctx == nil || action == nil {
		return ErrForbidden
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		return action(tx)
	})
}

func agentSource(observationID uuid.UUID, collectedAt, acceptedAt time.Time, facts *devicefactsrecord.Common, uploaded []ProfileIdentity, enrolment ProfileIdentity) *AgentSource {
	return &AgentSource{
		ObservationID: observationID.String(), CollectedAt: collectedAt.UTC(), AcceptedAt: acceptedAt.UTC(),
		Profiles:      ProjectProfiles(facts.ConfigurationProfiles, uploaded, enrolment),
		PrivacyGrants: ProjectDaemonPrivacyGrants(facts.Security.DaemonPrivacyGrants),
	}
}

func profileIdentities(ctx context.Context, tx pgx.Tx, deviceChannelID string, maximumItems uint64) ([]ProfileIdentity, error) {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT profile.profile_identifier, profile.profile_uuid
		FROM mdm_profiles AS profile
		JOIN mdm_profile_deliveries AS delivery ON delivery.profile_id = profile.id
		JOIN mdm_enrolments AS enrolment ON enrolment.id = delivery.enrolment_id
		WHERE enrolment.device_channel_id = $1
		LIMIT $2`, deviceChannelID, maximumItems+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := []ProfileIdentity{}
	for rows.Next() {
		var profile ProfileIdentity
		if err := rows.Scan(&profile.Identifier, &profile.UUID); err != nil || profile.Identifier == "" || !canonicalid.ValidPayloadUUID(profile.UUID) {
			return nil, ErrUnavailable
		}
		result = append(result, profile)
	}
	if err := rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	if uint64(len(result)) > maximumItems {
		return nil, ErrUnavailable
	}
	return result, nil
}

// readMDMProfiles trusts ProfileList only when its projected observed-count
// marker and every bounded safe profile scalar agree. The marker makes an
// acknowledged empty list different from a request that produced no result.
func readMDMProfiles(ctx context.Context, tx pgx.Tx, deviceChannelID string) (*[]MDMProfileObservation, error) {
	markerRows, err := tx.Query(ctx, `
		SELECT fact.value #>> '{}'
		FROM mdm_enrolments AS enrolment
		JOIN mdm_inventory_facts AS fact ON fact.enrolment_id = enrolment.id
		WHERE enrolment.device_channel_id = $1
		  AND enrolment.user_channel_id IS NULL
		  AND fact.request_type = 'ProfileList'
		  AND fact.path = 'ProfileList/_observedCount'
		ORDER BY fact.observed_at DESC, enrolment.id
		LIMIT 2`, deviceChannelID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer markerRows.Close()
	markers := []string{}
	for markerRows.Next() {
		var marker string
		if err := markerRows.Scan(&marker); err != nil {
			return nil, ErrUnavailable
		}
		markers = append(markers, marker)
	}
	if err := markerRows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	if len(markers) == 0 {
		return nil, nil
	}
	if len(markers) > 1 {
		return nil, ErrUnavailable
	}
	observedCount, parseErr := strconv.ParseUint(markers[0], 10, 64)
	if parseErr != nil {
		return nil, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `
		WITH profiles AS (
			SELECT split_part(fact.path, '/', 3)::bigint AS position,
				MAX(fact.value #>> '{}') FILTER (WHERE split_part(fact.path, '/', 4) = 'PayloadIdentifier') AS identifier,
				LOWER(MAX(fact.value #>> '{}') FILTER (WHERE split_part(fact.path, '/', 4) = 'PayloadUUID')) AS profile_uuid,
				MAX(fact.value #>> '{}') FILTER (WHERE split_part(fact.path, '/', 4) = 'PayloadDisplayName') AS display_name,
				MAX(fact.value #>> '{}') FILTER (WHERE split_part(fact.path, '/', 4) = 'PayloadOrganization') AS organization,
				COALESCE(BOOL_OR((fact.value #>> '{}')::boolean) FILTER (WHERE split_part(fact.path, '/', 4) = 'IsManaged'), false) AS managed
			FROM mdm_enrolments AS enrolment
			JOIN mdm_inventory_facts AS fact ON fact.enrolment_id = enrolment.id
			WHERE enrolment.device_channel_id = $1
			  AND enrolment.user_channel_id IS NULL
			  AND fact.request_type = 'ProfileList'
			  AND fact.path ~ '^ProfileList/ProfileList/[0-9]+/(PayloadIdentifier|PayloadUUID|PayloadDisplayName|PayloadOrganization|IsManaged)$'
			GROUP BY split_part(fact.path, '/', 3)::bigint
		)
		SELECT position, identifier, profile_uuid, display_name, organization, managed
		FROM profiles
		ORDER BY position`, deviceChannelID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := []MDMProfileObservation{}
	for rows.Next() {
		var position int64
		var profile MDMProfileObservation
		if err := rows.Scan(&position, &profile.Identifier, &profile.UUID, &profile.DisplayName, &profile.Organization, &profile.Managed); err != nil ||
			position != int64(len(result)) || profile.Identifier == "" || !canonicalid.ValidPayloadUUID(profile.UUID) {
			return nil, ErrUnavailable
		}
		result = append(result, profile)
	}
	if err := rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	if uint64(len(result)) < observedCount {
		return nil, nil
	}
	if uint64(len(result)) != observedCount {
		return nil, ErrUnavailable
	}
	return &result, nil
}

// Reconciliation passes nil to read every identity. For link review, use
// serials only to narrow the search. Keep values outside printable ASCII
// for the Go matcher: Unicode whitespace and case conversion can differ
// between PostgreSQL and Go. CorrelationCandidates checks all four fields.
// A nil serial list is the reconciler's full scan. Review only needs
// identities that could share a selected serial. The SQL test is exact
// for printable ASCII. Always keep other text for identityTuple's Unicode
// casing and whitespace rules, including a possible duplicate channel.
func readMDMDevices(ctx context.Context, tx pgx.Tx, maximumItems uint64, serials []string) ([]mdm.DeviceIdentity, error) {
	rows, err := tx.Query(ctx, `SELECT device_channel_id, serial_number, model_identifier, operating_system, os_version,
 EXISTS(SELECT 1 FROM mdm_enrolments ue WHERE ue.device_channel_id=mdm_devices.device_channel_id AND ue.enrolment_type IN ('user-enrollment-device','user-enrollment'))
 FROM mdm_devices
 WHERE $2::text[] IS NULL OR upper(btrim(serial_number) COLLATE "C")=ANY($2)
    OR serial_number COLLATE "C" ~ '[^ -~]'
 ORDER BY device_channel_id LIMIT $1`, maximumItems+1, serials)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := []mdm.DeviceIdentity{}
	for rows.Next() {
		var item mdm.DeviceIdentity
		var serialNumber, modelIdentifier, operatingSystem, osVersion *string
		if err := rows.Scan(&item.DeviceChannelID, &serialNumber, &modelIdentifier, &operatingSystem, &osVersion, &item.UserEnrollment); err != nil || item.DeviceChannelID == "" {
			return nil, ErrUnavailable
		}
		item.SerialNumber = dereference(serialNumber)
		item.ModelIdentifier = dereference(modelIdentifier)
		item.OperatingSystem = dereference(operatingSystem)
		item.OSVersion = dereference(osVersion)
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	if uint64(len(result)) > maximumItems {
		return nil, ErrUnavailable
	}
	return result, nil
}

func readAgentDevices(ctx context.Context, tx pgx.Tx, maximumItems uint64, serials []string) ([]mdm.AgentDeviceIdentity, error) {
	rows, err := tx.Query(ctx, `
		SELECT head.device_id,
		       observation.facts #>> '{hardware,serialNumber}',
		       observation.facts #>> '{hardware,modelIdentifier}',
		       observation.facts #>> '{operatingSystem,name}',
		       observation.facts #>> '{operatingSystem,version}'
		FROM device_fact_heads AS head
		JOIN device_fact_observations AS observation ON observation.id = head.observation_id
		JOIN managed_endpoints AS endpoint_record ON endpoint_record.id = head.device_id
		WHERE endpoint_record.status = 'active'
		  AND ($2::text[] IS NULL OR upper(btrim(observation.facts #>> '{hardware,serialNumber}') COLLATE "C")=ANY($2)
		    OR (observation.facts #>> '{hardware,serialNumber}') COLLATE "C" ~ '[^ -~]')
		ORDER BY head.device_id
		LIMIT $1`, maximumItems+1, serials)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := []mdm.AgentDeviceIdentity{}
	for rows.Next() {
		var item mdm.AgentDeviceIdentity
		var serialNumber, modelIdentifier, operatingSystem, osVersion *string
		if err := rows.Scan(&item.DeviceID, &serialNumber, &modelIdentifier, &operatingSystem, &osVersion); err != nil {
			return nil, ErrUnavailable
		}
		item.SerialNumber = dereference(serialNumber)
		item.ModelIdentifier = dereference(modelIdentifier)
		item.OperatingSystem = dereference(operatingSystem)
		item.OSVersion = dereference(osVersion)
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	if uint64(len(result)) > maximumItems {
		return nil, ErrUnavailable
	}
	return result, nil
}

func readCorrelationGuards(ctx context.Context, tx pgx.Tx, maximumItems uint64) (map[string]uuid.UUID, map[string]mdm.AgentDeviceCorrelation, map[string]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT device.device_channel_id,correlation.agent_device_id,coalesce(correlation.status,''),resolution.resolution,resolution.agent_device_id,coalesce(correlation.confidence,''),correlation.evidence,correlation.evidence_digest
FROM mdm_devices device LEFT JOIN mdm_agent_device_correlations correlation USING(device_channel_id)
LEFT JOIN LATERAL (
 SELECT resolution,agent_device_id FROM mdm_correlation_resolutions
 WHERE device_channel_id=device.device_channel_id
 ORDER BY created_at DESC,id DESC LIMIT 1
) resolution ON true
WHERE correlation.id IS NOT NULL OR resolution.resolution='bind'
ORDER BY device.device_channel_id LIMIT $1`, maximumItems+1)
	if err != nil {
		return nil, nil, nil, ErrUnavailable
	}
	defer rows.Close()
	bindings, current := map[string]uuid.UUID{}, map[string]mdm.AgentDeviceCorrelation{}
	decisions := map[string]uuid.UUID{}
	rowCount := uint64(0)
	for rows.Next() {
		rowCount++
		var channelID, status string
		var agentID, resolvedAgentID *uuid.UUID
		var resolution *string
		var confidence string
		var raw json.RawMessage
		var digest []byte
		if err := rows.Scan(&channelID, &agentID, &status, &resolution, &resolvedAgentID, &confidence, &raw, &digest); err != nil || channelID == "" {
			return nil, nil, nil, ErrUnavailable
		}
		old := mdm.AgentDeviceCorrelation{DeviceChannelID: channelID, Status: status, Confidence: confidence}
		if agentID != nil {
			old.AgentDeviceID = *agentID
		}
		// Only a fully equivalent projection may skip the write and its locks.
		expected, _, _, evidenceErr := correlationEvidence(old)
		actual, decodeErr := decodeCorrelationEvidence(raw, digest)
		if evidenceErr != nil || decodeErr != nil || actual != expected {
			old.Confidence = ""
		}
		// Rollout can commit a binding before the first correlation pass.
		if status != "" {
			current[channelID] = old
		}
		if resolution != nil && *resolution == "bind" && resolvedAgentID != nil {
			bindings[channelID] = *resolvedAgentID
			decisions[channelID] = *resolvedAgentID
		} else if resolution != nil && *resolution == "unbind" {
			decisions[channelID] = uuid.Nil
		} else if resolution == nil && status == mdm.CorrelationVerified && agentID != nil {
			bindings[channelID] = *agentID
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, ErrUnavailable
	}
	if rowCount > maximumItems {
		return nil, nil, nil, ErrUnavailable
	}
	return bindings, current, decisions, nil
}

func duplicateAgentResults(results []mdm.AgentDeviceCorrelation) map[uuid.UUID]bool {
	counts := make(map[uuid.UUID]uint64, len(results))
	for _, result := range results {
		if result.AgentDeviceID != uuid.Nil {
			counts[result.AgentDeviceID]++
		}
	}
	duplicates := map[uuid.UUID]bool{}
	for agentID, count := range counts {
		if count > 1 {
			duplicates[agentID] = true
		}
	}
	return duplicates
}

func correlationEvidence(result mdm.AgentDeviceCorrelation) (CorrelationEvidence, []byte, [sha256.Size]byte, error) {
	evidence := CorrelationEvidence{Basis: "current-correlation-evaluation", Tuple: "unavailable"}
	switch result.Status {
	case mdm.CorrelationVerified, mdm.CorrelationHigh:
		evidence = CorrelationEvidence{Basis: "complete-current-tuple", Tuple: "complete"}
	case mdm.CorrelationConflict:
		evidence = CorrelationEvidence{Basis: "conflicting-current-tuples", Tuple: "conflict"}
	case mdm.CorrelationUncorrelated:
		// The tuple may be incomplete or have no matching agent. Neither detail
		// is an attribution and the safe summary deliberately does not expose it.
	default:
		return CorrelationEvidence{}, nil, [sha256.Size]byte{}, ErrInvalidInput
	}
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return CorrelationEvidence{}, nil, [sha256.Size]byte{}, err
	}
	return evidence, encoded, sha256.Sum256(encoded), nil
}

func decodeCorrelationEvidence(raw json.RawMessage, digest []byte) (CorrelationEvidence, error) {
	var evidence CorrelationEvidence
	if err := json.Unmarshal(raw, &evidence); err != nil || !validCorrelationEvidence(evidence) {
		return CorrelationEvidence{}, ErrUnavailable
	}
	canonical, err := json.Marshal(evidence)
	canonicalDigest := sha256.Sum256(canonical)
	if err != nil || len(digest) != sha256.Size || !bytes.Equal(canonicalDigest[:], digest) {
		return CorrelationEvidence{}, ErrUnavailable
	}
	return evidence, nil
}

func validCorrelationEvidence(value CorrelationEvidence) bool {
	return (value.Basis == "complete-current-tuple" && value.Tuple == "complete") ||
		(value.Basis == "conflicting-current-tuples" && value.Tuple == "conflict") ||
		(value.Basis == "current-correlation-evaluation" && value.Tuple == "unavailable")
}

// clearCorrelationAgents removes only bindings that are absent from the final
// desired projection or point at a different endpoint. Keeping stable IDs in
// place avoids a NULL-then-same-ID foreign-key rewrite on every pass.
func clearCorrelationAgents(ctx context.Context, tx pgx.Tx, now time.Time, currentAgents, desiredAgents map[string]uuid.UUID) error {
	result := mdm.AgentDeviceCorrelation{Status: mdm.CorrelationUncorrelated, Confidence: "none"}
	_, encoded, digest, err := correlationEvidence(result)
	if err != nil {
		return ErrUnavailable
	}
	for channelID, currentAgentID := range currentAgents {
		if desiredAgentID, present := desiredAgents[channelID]; present && desiredAgentID == currentAgentID {
			continue
		}
		if _, err := tx.Exec(ctx, `
			UPDATE mdm_agent_device_correlations
			SET agent_device_id = NULL, status = 'uncorrelated', confidence = 'none', evidence = $1::jsonb, evidence_digest = $2, evaluated_at = $3
			WHERE device_channel_id = $4 AND agent_device_id = $5`, string(encoded), digest[:], now.UTC(), channelID, currentAgentID); err != nil {
			if retriableConcurrencyFailure(err) {
				return errRetriableConcurrency
			}
			return ErrUnavailable
		}
	}
	return nil
}

func validCorrelation(status, confidence string) bool {
	return (status == mdm.CorrelationVerified && confidence == "verified") ||
		(status == mdm.CorrelationHigh && confidence == "high") ||
		((status == mdm.CorrelationUncorrelated || status == mdm.CorrelationConflict) && confidence == "none")
}

func parseUUID(value string) (uuid.UUID, error) { return canonicalid.ParseOr(value, ErrInvalidInput) }

func canonicalUUID(value string) bool { return canonicalid.Valid(value) }

func dereference(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func readMDMDeclarative(ctx context.Context, tx pgx.Tx, deviceChannelID string, maximum uint64) (MDMDeclarative, error) {
	return readMDMDeclarativeChannels(ctx, tx, deviceChannelID, nil, maximum)
}

// readMDMDeclarativeChannels also supports an exact enrolment record. That
// projection keeps channel controls and declaration evidence, not raw inventory
// from another tab or another channel on the same physical device.
func readMDMDeclarativeChannels(ctx context.Context, tx pgx.Tx, deviceChannelID string, exactEnrolment *uuid.UUID, maximum uint64) (MDMDeclarative, error) {
	result := MDMDeclarative{Status: "observed", Channels: []MDMDeclarativeChannel{}}
	// A reported fact from an earlier authentication generation is unknown, so its
	// declarations read pending rather than matched, the report timestamps
	// describe only a current-generation report, and the advertised client
	// capabilities show only while a current-generation report carries them (AGENT-NOTES.md, "MDM
	// authentication-generation evidence").
	rows, err := tx.Query(ctx, `
SELECT enrolment.id, target.channel,
       state.enabled_at, state.enabled_by, enrolment.enabled, enrolment.checked_out,
       enrolment.supervised,
       COALESCE(target.operating_system,''), COALESCE(target.os_version,''), target.enrollment,target.scope,
       COALESCE(target.platform,''),COALESCE(target.model_family,''),target.supervision_known,target.supervised,target.ade,target.shared_ipad,
       CASE WHEN EXISTS (SELECT 1 FROM mdm_declaration_status_facts capability
            WHERE capability.enrolment_id = enrolment.id AND capability.path = 'management.client-capabilities'
            AND `+statusfacts.CurrentGenerationFactPredicate("capability")+`)
            THEN enrolment.ddm_client_capabilities ELSE '{}'::jsonb END,
       manifest.declarations_token, manifest.manifest,
       CASE WHEN `+statusfacts.CurrentGenerationLastReportPredicate("ingest")+` THEN ingest.last_report_at END,
       CASE WHEN `+statusfacts.CurrentGenerationFullReportPredicate("ingest")+` THEN ingest.last_full_report_at END,
       CASE WHEN `+statusfacts.CurrentGenerationManifestFailurePredicate("ingest")+` THEN ingest.manifest_recompute_failed_at END,
       CASE WHEN `+statusfacts.CurrentGenerationManifestFailurePredicate("ingest")+` THEN diagnostic.kind END,
       (SELECT count(*) FROM mdm_declaration_assignments assignment WHERE assignment.enrolment_id = enrolment.id),
       CASE WHEN `+statusfacts.CurrentGenerationLastReportPredicate("ingest")+` THEN ingest.dropped_tally ELSE 0 END,
       facts.value
FROM mdm_enrolments enrolment
JOIN mdm_enrolment_validation_target target ON target.enrolment_id=enrolment.id
LEFT JOIN mdm_enrolment_declarative_state state ON state.enrolment_id = enrolment.id
LEFT JOIN mdm_enrolment_declaration_manifests manifest ON manifest.enrolment_id = enrolment.id
LEFT JOIN mdm_declaration_status_ingest ingest ON ingest.enrolment_id = enrolment.id
LEFT JOIN mdm_declarative_manifest_diagnostics diagnostic ON diagnostic.enrolment_id=ingest.enrolment_id
 AND diagnostic.authentication_generation=ingest.authentication_generation AND diagnostic.marked_at=ingest.manifest_recompute_failed_at
LEFT JOIN mdm_declaration_status_facts facts ON facts.enrolment_id = enrolment.id AND facts.path = 'management.declarations'
 AND `+statusfacts.UsableStatusFactPredicate("facts")+`
WHERE ($3::uuid IS NULL AND enrolment.device_channel_id = $1) OR enrolment.id = $3
ORDER BY CASE WHEN enrolment.user_channel_id IS NULL THEN 0 ELSE 1 END, enrolment.id
LIMIT $2`, deviceChannelID, maximum+1, exactEnrolment)
	if err != nil {
		return MDMDeclarative{}, ErrUnavailable
	}
	defer rows.Close()
	targets := []mdmschema.Target{}
	for rows.Next() {
		var enrolmentID uuid.UUID
		var channel string
		var target mdmschema.Target
		var enabledAt *time.Time
		var enabledBy, token *string
		var enrolmentEnabled, checkedOut bool
		var supervised *bool
		var capabilities, manifestRaw, reportedRaw json.RawMessage
		var lastReport, lastFull, recomputeFailed *time.Time
		var evaluationKind *string
		var assigned int
		var dropped int64
		if err := rows.Scan(&enrolmentID, &channel, &enabledAt, &enabledBy, &enrolmentEnabled, &checkedOut, &supervised, &target.OS, &target.OSVersion, &target.Enrollment, &target.Scope, &target.Platform, &target.ModelFamily, &target.SupervisionKnown, &target.Supervised, &target.ADE, &target.SharedIPad, &capabilities, &token, &manifestRaw, &lastReport, &lastFull, &recomputeFailed, &evaluationKind, &assigned, &dropped, &reportedRaw); err != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		target.Channel = channel
		item, err := buildMDMDeclarativeChannel(enrolmentID, channel, enabledAt, enabledBy, enrolmentEnabled, checkedOut, supervised, target, capabilities, token, manifestRaw, lastReport, lastFull, recomputeFailed, assigned, reportedRaw)
		if err != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		item.ManifestEvaluationKind = evaluationKind
		item.StatusEntriesDropped = dropped
		result.Channels = append(result.Channels, item)
		targets = append(targets, target)
	}
	if rows.Err() != nil || uint64(len(result.Channels)) > maximum {
		return MDMDeclarative{}, ErrUnavailable
	}
	rows.Close()
	queries := mdmdb.New(tx)
	for index := range result.Channels {
		enrolmentID, err := canonicalid.Read(result.Channels[index].EnrolmentID)
		if err != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		budget := declarativeReadBudget{remaining: maximumDeclarativeReadBytes}
		if exactEnrolment != nil {
			channel := &result.Channels[index]
			channel.AgentPackages = []appinstall.AgentPackageStatus{}
			channel.Receipts, err = readMDMDeclarativeReceipts(ctx, queries, enrolmentID, maximum, &budget)
			if err != nil {
				return MDMDeclarative{}, ErrUnavailable
			}
			channel.EnabledByDisplayName, err = declarativeActorName(ctx, tx, channel.EnabledBy)
			if err != nil {
				return MDMDeclarative{}, ErrUnavailable
			}
			if err := readEnrolmentChannelStatus(ctx, tx, channel, enrolmentID, maximum, &budget, targets[index]); err != nil {
				return MDMDeclarative{}, ErrUnavailable
			}
			continue
		}
		document, readErr := statusfacts.ReadEnrolment(ctx, tx, enrolmentID)
		if readErr != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		encoded, encodeErr := json.Marshal(document)
		if encodeErr != nil || budget.consume(encoded) != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		result.Channels[index].DeviceFacts = platformDeviceFacts(document, targets[index])
		result.Channels[index].Receipts, err = readMDMDeclarativeReceipts(ctx, queries, enrolmentID, maximum, &budget)
		if err != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		result.Channels[index].StatusFacts, err = readMDMDeclarativeStatusFacts(ctx, queries, enrolmentID, maximum, &budget, targets[index])
		if err != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		// Older ingests allowed any shape and target for beta enrolment. A
		// retained value still has to match Apple's item and the current target.
		betaStatusAllowed := mdmschema.Validate(mdmschema.FamilyStatusItem, declarative.BetaEnrollmentStatus, targets[index]) == nil
		facts := slices.DeleteFunc(result.Channels[index].StatusFacts, func(fact MDMDeclarativeFact) bool {
			if fact.Path == mdmschema.BatteryShipModeStatus {
				var value string
				return mdmschema.Validate(mdmschema.FamilyStatusItem, fact.Path, targets[index]) != nil ||
					json.Unmarshal(fact.Value, &value) != nil || !mdmschema.ValidBatteryShipMode(value)
			}
			if fact.Path == declarative.BetaEnrollmentStatus {
				return !betaStatusAllowed || !declarative.ValidBetaEnrollmentStatus(fact.Value)
			}
			// Content Caching facts must still qualify on this channel at read
			// time. Use the source item, not the path with a parent or peer ID.
			return strings.HasPrefix(fact.Source, "content-cache.") &&
				mdmschema.Validate(mdmschema.FamilyStatusItem, fact.Source, targets[index]) != nil
		})
		result.Channels[index].StatusFacts = facts
		if err := appendMigrationProgress(ctx, tx, &result.Channels[index], enrolmentID, &budget, nil); err != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		if scopeExchangeStatus(result.Channels[index].StatusFacts, targets[index], document) != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		result.Channels[index].InventoryFacts, err = readMDMDeclarativeInventoryFacts(ctx, queries, enrolmentID)
		if err != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
		channel := &result.Channels[index]
		channel.AgentPackages, channel.AgentPackagesTruncated, err = readAgentPackageHistory(ctx, tx, enrolmentID, maximum, &budget)
		if err != nil {
			return MDMDeclarative{}, ErrUnavailable
		}
	}
	return result, nil
}
func declarativeActorName(ctx context.Context, tx pgx.Tx, actor *string) (*string, error) {
	if actor != nil && *actor == declarative.AutomaticEnablementActor {
		name := "Automatic enablement"
		return &name, nil
	}
	return actorname.Resolve(ctx, tx, actor)
}

func buildMDMDeclarativeChannel(enrolmentID uuid.UUID, channel string, enabledAt *time.Time, enabledBy *string, enrolmentEnabled, checkedOut bool, supervised *bool, target mdmschema.Target, capabilitiesRaw json.RawMessage, token *string, manifestRaw json.RawMessage, lastReport, lastFull, recomputeFailed *time.Time, assigned int, reportedRaw json.RawMessage) (MDMDeclarativeChannel, error) {
	capabilities := declarative.ParseClientCapabilities(capabilitiesRaw)
	capabilityState := "not-reported"
	if string(capabilitiesRaw) != "{}" && !capabilities.Known {
		capabilityState = "unreadable"
	}
	if capabilities.Known {
		capabilityState = "advertised"
	}
	var supervisedValue *bool
	if supervised != nil {
		value := *supervised
		supervisedValue = &value
	}
	channelState := MDMDeclarativeChannel{EnrolmentID: enrolmentID.String(), Channel: channel, Enabled: enabledAt != nil, EnabledAt: utcTime(enabledAt), EnabledBy: enabledBy, SupervisionKnown: supervisedValue != nil, Supervised: supervisedValue, PreSyncRefusal: declarativePreSyncRefusal(enabledAt != nil, enrolmentEnabled, checkedOut, token, target), Capabilities: capabilityState, ManifestRecomputeFailed: utcTime(recomputeFailed), AssignedCount: assigned, LastReportAt: utcTime(lastReport), LastFullReportAt: utcTime(lastFull), Declarations: []MDMDeclarationState{}, Receipts: []MDMDeclarativeReceipt{}, StatusFacts: []MDMDeclarativeFact{}, InventoryFacts: []MDMDeclarativeFact{}, DeviceFacts: statusfacts.Unreported()}
	var manifest declarative.Manifest
	if len(manifestRaw) > 0 && json.Unmarshal(manifestRaw, &manifest) != nil {
		return MDMDeclarativeChannel{}, errors.New("invalid persisted declarative manifest")
	}
	var reported declarativeReported
	reportedAvailable := len(reportedRaw) > 0 && json.Unmarshal(reportedRaw, &reported) == nil
	if !reportedAvailable {
		reported = declarativeReported{}
	}
	sent := sentDeclarations(manifest)
	// Without current capabilities nothing new is admitted, but the last
	// evaluated manifest keeps being served: it is withheld only when it lists
	// nothing.
	channelState.ManifestWithheld = capabilityState != "advertised" && assigned > 0 && len(sent) == 0
	observed := reportedDeclarations(reported)
	keys := map[string]struct{}{}
	for key := range sent {
		keys[key] = struct{}{}
	}
	for key := range observed {
		keys[key] = struct{}{}
	}
	drifting := false
	for key := range keys {
		sentValue, hasSent := sent[key]
		reportedValue, hasReported := observed[key]
		var left *DeclarationSent
		var right *DeclarationReported
		if hasSent {
			sentCopy := sentValue.sent
			left = &sentCopy
		}
		if hasReported {
			reportedCopy := reportedValue.reported
			right = &reportedCopy
		}
		state := classifyDeclarationDrift(left, right)
		reasonCodes := []string{}
		if hasReported {
			reasonCodes = append(reasonCodes, reportedValue.reasonCodes...)
		}
		row := MDMDeclarationState{Identifier: reportedValue.identifier, Class: reportedValue.class, State: state, ReasonCodes: reasonCodes}
		if !hasReported {
			row.Identifier = sentValue.identifier
			row.Class = sentValue.class
		}
		if hasReported {
			row.Active = &right.Active
			row.Valid = &right.Valid
		}
		channelState.Declarations = append(channelState.Declarations, row)
		drifting = drifting || countsAsDrift(row.Class, row.Identifier, state, right)
	}
	sort.Slice(channelState.Declarations, func(i, j int) bool {
		if channelState.Declarations[i].Class == channelState.Declarations[j].Class {
			return channelState.Declarations[i].Identifier < channelState.Declarations[j].Identifier
		}
		return declarationClassOrder(channelState.Declarations[i].Class) < declarationClassOrder(channelState.Declarations[j].Class)
	})
	channelState.Drift = "unreported"
	if reportedAvailable {
		channelState.Drift = "converged"
		if drifting {
			channelState.Drift = "drifting"
		}
	}
	return channelState, nil
}

type declarativeReported struct {
	Activations    []declarativeReportedItem `json:"activations"`
	Configurations []declarativeReportedItem `json:"configurations"`
	Assets         []declarativeReportedItem `json:"assets"`
	Management     []declarativeReportedItem `json:"management"`
}
type declarativeReportedItem struct {
	Identifier  string `json:"identifier"`
	ServerToken string `json:"server-token"`
	Active      bool   `json:"active"`
	Valid       string `json:"valid"`
	Reasons     []struct {
		Code string `json:"code"`
	} `json:"reasons"`
}
type declarationObservation struct {
	identifier, class string
	reported          DeclarationReported
	reasonCodes       []string
}
type sentDeclaration struct {
	identifier, class string
	sent              DeclarationSent
}

func sentDeclarations(manifest declarative.Manifest) map[string]sentDeclaration {
	result := map[string]sentDeclaration{}
	add := func(class string, items []declarative.Item) {
		for _, item := range items {
			result[class+"\x00"+item.Identifier] = sentDeclaration{identifier: item.Identifier, class: class, sent: DeclarationSent{ServerToken: item.ServerToken}}
		}
	}
	add("activation", manifest.Declarations.Activations)
	add("configuration", manifest.Declarations.Configurations)
	add("asset", manifest.Declarations.Assets)
	add("management", manifest.Declarations.Management)
	return result
}
func reportedDeclarations(reported declarativeReported) map[string]declarationObservation {
	result := map[string]declarationObservation{}
	add := func(class string, items []declarativeReportedItem) {
		for _, item := range items {
			if item.Identifier == "" {
				continue
			}
			codes := make([]string, 0, len(item.Reasons))
			for _, reason := range item.Reasons {
				if reason.Code != "" && len(codes) < 8 && len(reason.Code) <= 128 {
					codes = append(codes, reason.Code)
				}
			}
			result[class+"\x00"+item.Identifier] = declarationObservation{identifier: item.Identifier, class: class, reported: DeclarationReported{ServerToken: item.ServerToken, Active: item.Active, Valid: item.Valid, Class: class}, reasonCodes: codes}
		}
	}
	add("activation", reported.Activations)
	add("configuration", reported.Configurations)
	add("asset", reported.Assets)
	add("management", reported.Management)
	return result
}
func declarationClassOrder(class string) int {
	switch class {
	case "activation":
		return 0
	case "configuration":
		return 1
	case "asset":
		return 2
	default:
		return 3
	}
}

func declarativePreSyncRefusal(declarativeEnabled, enrolmentEnabled, checkedOut bool, token *string, target mdmschema.Target) MDMPreSyncRefusal {
	var reason string
	switch {
	case target.Enrollment != "user" && !target.SupervisionKnown:
		reason = "unsupported-target"
	case mdmschema.Validate(mdmschema.FamilyCommand, "DeclarativeManagement", target) != nil:
		reason = "unsupported-target"
	case mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeclarativeManagement", "Data", target) != nil:
		reason = "unsupported-target"
	case !declarativeEnabled || !enrolmentEnabled:
		reason = "not-enabled"
	case checkedOut:
		reason = "checked-out"
	case token == nil || !validDeclarativeToken(*token):
		reason = "manifest-unavailable"
	default:
		return MDMPreSyncRefusal{}
	}
	return MDMPreSyncRefusal{Refused: true, Reason: &reason}
}

func validDeclarativeToken(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}

// maximumDeclarativeReadBytes fits the largest stored status document beside
// one mebibyte of receipts, facts and package history.
const maximumDeclarativeReadBytes = statusfacts.MaximumDocumentBytes + 1<<20

type declarativeReadBudget struct{ remaining int }

func (budget *declarativeReadBudget) consume(value []byte) error {
	return budget.consumeLength(len(value))
}

func (budget *declarativeReadBudget) consumeLength(length int) error {
	if budget == nil || length < 0 || length > budget.remaining {
		return ErrUnavailable
	}
	budget.remaining -= length
	return nil
}

func (budget *declarativeReadBudget) check(itemCount, valueBytes int64, maximum uint64) error {
	if budget == nil || itemCount < 0 || uint64(itemCount) > maximum || valueBytes < 0 || valueBytes > int64(budget.remaining) {
		return ErrUnavailable
	}
	return nil
}

func declarativeReadLimit(maximum uint64) (int32, error) {
	if maximum == 0 || maximum >= uint64(math.MaxInt32) {
		return 0, ErrUnavailable
	}
	return int32(maximum + 1), nil
}

func readMDMDeclarativeReceipts(ctx context.Context, queries *mdmdb.Queries, enrolmentID uuid.UUID, maximum uint64, budget *declarativeReadBudget) ([]MDMDeclarativeReceipt, error) {
	limit, err := declarativeReadLimit(maximum)
	if err != nil {
		return nil, err
	}
	enrolment := pgtype.UUID{Bytes: enrolmentID, Valid: true}
	preflight, err := queries.GetMDMDeclarativeReadReceiptBudget(ctx, mdmdb.GetMDMDeclarativeReadReceiptBudgetParams{EnrolmentID: enrolment, MaximumItems: limit})
	if err != nil || budget.check(preflight.ItemCount, preflight.ValueBytes, maximum) != nil {
		return nil, ErrUnavailable
	}
	rows, err := queries.ListMDMDeclarativeReadReceipts(ctx, mdmdb.ListMDMDeclarativeReadReceiptsParams{EnrolmentID: enrolment, MaximumItems: limit - 1})
	if err != nil || uint64(len(rows)) > maximum {
		return nil, ErrUnavailable
	}
	result := make([]MDMDeclarativeReceipt, 0, len(rows))
	for _, row := range rows {
		if !row.QueueID.Valid || !row.RequestedAt.Valid || budget.consume(row.RawPayload) != nil {
			return nil, ErrUnavailable
		}
		receipt := MDMDeclarativeReceipt{CommandUUID: row.CommandUuid, QueueID: uuid.UUID(row.QueueID.Bytes).String(), RequestedAt: row.RequestedAt.Time.UTC(), QueueStage: row.QueueStage}
		if row.ResultStage.Valid {
			value := row.ResultStage.String
			receipt.ResultStage = &value
		}
		if row.ReceivedAt.Valid {
			value := row.ReceivedAt.Time.UTC()
			receipt.ReceivedAt = &value
		}
		if row.FailureStage.Valid {
			value := row.FailureStage.String
			receipt.FailureStage = &value
		}
		result = append(result, receipt)
	}
	return result, nil
}

// The enrolment detail caller has selected one active device channel. Keep
// its Inventory projection narrower than the linked device's raw fact table.
func readEnrolmentChannelStatus(ctx context.Context, tx pgx.Tx, channel *MDMDeclarativeChannel, id uuid.UUID, maximum uint64, budget *declarativeReadBudget, target mdmschema.Target) error {
	if target.Enrollment == "user" || target.Channel != "device" {
		return nil
	}
	allowed := make(map[string]bool)
	admit := func(item string) {
		if mdmschema.Validate(mdmschema.FamilyStatusItem, item, target) == nil {
			allowed[item] = true
		}
	}
	admit(declarative.BetaEnrollmentStatus)
	// iOS has its own top-level statusFacts projection.
	switch target.Platform {
	case "macos":
		admit("content-cache.info")
		admit("content-cache.status")
		admit("content-cache.parents")
		admit("content-cache.peers")
		admit("screensharing.connection.group.unresolved-connection")
		admit(declarative.MigrationStatePath)
		admit(declarative.MigrationReportPath)
		admit("management.client-capabilities")
	case "tvos", "visionos", "watchos":
		admit("management.client-capabilities")
		admit("mdm.app")
		if target.Platform == "tvos" {
			admit("enhanced-logging.noninteractive-eligibility")
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	facts, err := readMDMDeclarativeStatusFacts(ctx, mdmdb.New(tx), id, maximum, budget, target)
	if err != nil {
		return err
	}
	for _, fact := range facts {
		// Incremental paths carry a bracketed identifier. Validate the source
		// item, never a prefix, and never use this path for migration data.
		if !allowed[fact.Source] || fact.Source == declarative.MigrationStatePath || fact.Source == declarative.MigrationReportPath {
			continue
		}
		switch fact.Source {
		case "mdm.app":
			fact.Value = enrolmentAppValue(fact)
			if fact.Value == nil {
				continue
			}
		case "enhanced-logging.noninteractive-eligibility":
			if fact.Path != fact.Source || (string(fact.Value) != "true" && string(fact.Value) != "false") {
				continue
			}
		case "content-cache.parents", "content-cache.peers", "screensharing.connection.group.unresolved-connection":
			if !strings.HasPrefix(fact.Path, fact.Source+"[") || !strings.HasSuffix(fact.Path, "]") {
				continue
			}
		default:
			if fact.Path != fact.Source || (fact.Source == declarative.BetaEnrollmentStatus && !declarative.ValidBetaEnrollmentStatus(fact.Value)) {
				continue
			}
		}
		channel.StatusFacts = append(channel.StatusFacts, fact)
	}
	if allowed[declarative.MigrationStatePath] || allowed[declarative.MigrationReportPath] {
		return appendMigrationProgress(ctx, tx, channel, id, budget, allowed)
	}
	return nil
}

// EnrolmentAppStates lists the mdm.app states in Apple's 4247d8083 release.
// The declaratively managed app list has a different set of states.
func EnrolmentAppStates() []string {
	return []string{
		"queued", "needs-redemption", "redeeming", "prompting", "prompting-for-login",
		"validating-purchase", "prompting-for-update", "prompting-for-update-login",
		"prompting-for-management", "validating-update", "updating", "installing",
		"managed", "managed-but-uninstalled", "unknown", "user-installed-app",
		"user-rejected", "update-rejected", "management-rejected", "failed",
	}
}

// Select exact keys rather than decoding a struct with case-insensitive aliases.
// Never return an unrecognised member, a tombstone or a mismatched list entry.
func enrolmentAppValue(fact MDMDeclarativeFact) json.RawMessage {
	var fields map[string]any
	if json.Unmarshal(fact.Value, &fields) != nil {
		return nil
	}
	id, _ := fields["identifier"].(string)
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, "[]") || fact.Path != "mdm.app["+id+"]" {
		return nil
	}
	if removed, present := fields["_removed"]; present && removed != false {
		return nil
	}
	app := map[string]string{"identifier": id}
	for _, key := range []string{"name", "version", "short-version", "external-version-id", "state"} {
		if raw, present := fields[key]; present {
			value, ok := raw.(string)
			if !ok || (key == "state" && !slices.Contains(EnrolmentAppStates(), value)) {
				return nil
			}
			app[key] = value
		}
	}
	value, err := json.Marshal(app)
	if err != nil {
		return nil
	}
	return value
}

// Linked records can label a stale observation. Enrolment Inventory must not
// disclose even its timestamp. Both surfaces use only the closed summary.
func appendMigrationProgress(ctx context.Context, tx pgx.Tx, channel *MDMDeclarativeChannel, id uuid.UUID, budget *declarativeReadBudget, allowed map[string]bool) error {
	progress, err := declarative.ReadMigrationProgress(ctx, tx, id)
	if err != nil {
		return ErrUnavailable
	}
	for _, fact := range progress {
		if allowed != nil && (!allowed[fact.Path] || fact.Value.Status == "stale") {
			continue
		}
		value, err := json.Marshal(fact.Value)
		if err != nil || budget.consume(value) != nil {
			return ErrUnavailable
		}
		channel.StatusFacts = append(channel.StatusFacts, MDMDeclarativeFact{Path: fact.Path, Source: fact.Path, Value: value, ObservedAt: fact.ObservedAt})
	}
	return nil
}

func readMDMDeclarativeStatusFacts(ctx context.Context, queries *mdmdb.Queries, enrolmentID uuid.UUID, maximum uint64, budget *declarativeReadBudget, target mdmschema.Target) ([]MDMDeclarativeFact, error) {
	limit, err := declarativeReadLimit(maximum)
	if err != nil {
		return nil, err
	}
	enrolment := pgtype.UUID{Bytes: enrolmentID, Valid: true}
	preflight, err := queries.GetMDMDeclarativeReadStatusFactBudget(ctx, mdmdb.GetMDMDeclarativeReadStatusFactBudgetParams{EnrolmentID: enrolment, MaximumItems: limit})
	if err != nil || budget.check(preflight.ItemCount, preflight.ValueBytes, maximum) != nil {
		return nil, ErrUnavailable
	}
	rows, err := queries.ListMDMDeclarativeReadStatusFacts(ctx, mdmdb.ListMDMDeclarativeReadStatusFactsParams{EnrolmentID: enrolment, MaximumItems: limit - 1})
	if err != nil || uint64(len(rows)) > maximum {
		return nil, ErrUnavailable
	}
	result := make([]MDMDeclarativeFact, 0, len(rows))
	for _, row := range rows {
		if row.Path == declarative.MigrationStatePath || row.Path == declarative.MigrationReportPath {
			continue
		}
		// An unsolicited or retained report cannot qualify an unsupported target.
		if row.Path == declarative.SystemHealthStatus && mdmschema.Validate(mdmschema.FamilyStatusItem, row.Path, target) != nil {
			continue
		}
		if !row.ObservedAt.Valid || budget.consumeLength(len(row.Path)+len(row.Source)+len(row.Value)) != nil {
			return nil, ErrUnavailable
		}
		value, err := withoutServerTokens(row.Value)
		if err != nil {
			return nil, ErrUnavailable
		}
		result = append(result, MDMDeclarativeFact{Path: row.Path, Source: row.Source, Value: append(json.RawMessage(nil), value...), ObservedAt: row.ObservedAt.Time.UTC()})
	}
	return result, nil
}

// readMDMDeclarativeInventoryFacts returns every stored inventory fact. No list
// has an item cap, so the facts have a byte budget of their own, apart from the
// channel's declarative one, sized for several full replies.
func readMDMDeclarativeInventoryFacts(ctx context.Context, queries *mdmdb.Queries, enrolmentID uuid.UUID) ([]MDMDeclarativeFact, error) {
	const limit = math.MaxInt32
	budget := &declarativeReadBudget{remaining: mdminventory.DeviceReadBytes()}
	enrolment := pgtype.UUID{Bytes: enrolmentID, Valid: true}
	preflight, err := queries.GetMDMDeclarativeReadInventoryFactBudget(ctx, mdmdb.GetMDMDeclarativeReadInventoryFactBudgetParams{EnrolmentID: enrolment, ExcludedPath: mdminventory.InstalledApplicationsPath, MaximumItems: limit})
	if err != nil || budget.check(preflight.ItemCount, preflight.ValueBytes, limit) != nil {
		return nil, ErrUnavailable
	}
	rows, err := queries.ListMDMDeclarativeReadInventoryFacts(ctx, mdmdb.ListMDMDeclarativeReadInventoryFactsParams{EnrolmentID: enrolment, ExcludedPath: mdminventory.InstalledApplicationsPath, MaximumItems: limit})
	if err != nil {
		return nil, ErrUnavailable
	}
	result := make([]MDMDeclarativeFact, 0, len(rows))
	for _, row := range rows {
		if !row.ObservedAt.Valid || budget.consumeLength(len(row.Path)+len(row.Source)+len(row.Value)) != nil {
			return nil, ErrUnavailable
		}
		value, err := withoutServerTokens(row.Value)
		if err != nil {
			return nil, ErrUnavailable
		}
		result = append(result, MDMDeclarativeFact{Path: row.Path, Source: row.Source, Value: append(json.RawMessage(nil), value...), ObservedAt: row.ObservedAt.Time.UTC()})
	}
	return result, nil
}

func utcTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	utcCopy := value.UTC()
	return &utcCopy
}
