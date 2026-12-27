package appinstall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var (
	ErrInvalidDelivery = errors.New("invalid enterprise application delivery")
	ErrForbidden       = errors.New("enterprise application delivery forbidden")
	ErrNotFound        = errors.New("enterprise application delivery not found")
	// ErrIdempotencyConflict is a reused Idempotency-Key whose request differs
	// from the one it first accepted. Nothing is queued.
	ErrIdempotencyConflict = errors.New("enterprise application delivery key reused for a different request")
)

// Keep the public refusal opaque while transaction owners can inspect the
// original database/context cause. Generic callers retain the delivery domain.
type deliveryReadFailure struct{ cause error }

func (e deliveryReadFailure) Error() string { return ErrInvalidDelivery.Error() }
func (e deliveryReadFailure) Unwrap() []error {
	return []error{ErrInvalidDelivery, e.cause}
}

const commandTTL = 7 * 24 * time.Hour

type Input struct {
	EnrolmentID      string
	Package          Package
	BundleIdentifier string
	ExpectedVersion  string
	// IdempotencyKey is optional. When set, the same requester replaying the
	// same key and request receives the original receipt and nothing new is
	// queued; the same key with a different request is ErrIdempotencyConflict.
	// It is never part of the request fingerprint or stored in clear.
	IdempotencyKey string
	// HostedOrigin is set only by the package catalogue, for a package this
	// server hosts: the Mac fetches the manifest and package from this origin
	// through signed URLs issued when the command is sent (hosted.go). Package.URL
	// is then the package's own locator, which no Mac fetches.
	HostedOrigin string
}
type Delivery struct {
	ID               string    `json:"id"`
	CommandUUID      string    `json:"commandUuid"`
	ManifestURL      string    `json:"manifestUrl"`
	BundleIdentifier string    `json:"bundleIdentifier"`
	ExpectedVersion  string    `json:"expectedVersion"`
	State            string    `json:"state"`
	RequestedAt      time.Time `json:"requestedAt"`
}
type Service struct {
	pool           *pgxpool.Pool
	manifestOrigin string

	agentDeclarations        AgentPackageDeclarations
	freshMacReleaseTransport http.RoundTripper
	appender                 *audit.PostgresAppender
}

// NewService accepts the fixed public HTTPS origin only. It has no package
// fetcher: the enrolled Mac fetches the operator's package URL directly.
func NewService(pool *pgxpool.Pool, manifestOrigin string) (*Service, error) {
	if pool == nil || !validManifestOrigin(manifestOrigin) {
		return nil, ErrInvalidDelivery
	}
	return &Service{pool: pool, manifestOrigin: manifestOrigin, appender: audit.NewPostgresAppender()}, nil
}

// validManifestOrigin matches the canonical public origin contract at the
// constructor boundary. Do not use it for package or command URLs, which
// intentionally include paths.
func validManifestOrigin(value string) bool {
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Port() == "443" || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return false
	}
	hostname := parsed.Hostname()
	return hostname != "" && parsed.Host == strings.ToLower(parsed.Host) && hostname == strings.ToLower(hostname) && !strings.HasSuffix(hostname, ".") && parsed.String() == value
}

func (service *Service) Create(ctx context.Context, session auth.Session, input Input) (Delivery, error) {
	return service.create(ctx, session, input, nil)
}

func (service *Service) create(ctx context.Context, session auth.Session, input Input, agent *AgentDelivery) (Delivery, error) {
	if service == nil || service.pool == nil {
		return Delivery{}, ErrInvalidDelivery
	}
	key, err := newReplayKey(session, input, agent != nil)
	if err != nil {
		return Delivery{}, err
	}
	var result Delivery
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if key != nil {
			replayed, err := key.replay(ctx, tx, session, authz.SoftwareManage, &result, agent)
			if err != nil || replayed {
				return err
			}
		}
		var err error
		result, err = service.createTx(ctx, tx, nil, session, input, agent, catalogueAuthority{})
		if err != nil {
			return err
		}
		if err := service.recordAccepted(ctx, tx, session, input, result, agent); err != nil {
			return err
		}
		if key != nil {
			return key.store(ctx, tx, result, agent)
		}
		return nil
	})
	if err != nil {
		return Delivery{}, err
	}
	return result, nil
}

// CreateTx retains the ordinary package validation, rights and target checks,
// but emits the command and receipt in a caller-owned publication transaction.
func (service *Service) CreateTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session auth.Session, input Input) (Delivery, error) {
	if tx == nil || scope == nil {
		return Delivery{}, ErrInvalidDelivery
	}
	return service.createTx(ctx, tx, scope, session, input, nil, catalogueAuthority{})
}

func (service *Service) createTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session auth.Session, input Input, agent *AgentDelivery, catalogue catalogueAuthority, accepted ...*mdmboundary.AcceptedCohortAuthority) (Delivery, error) {
	if service == nil || service.pool == nil || !canonicalUUID(input.EnrolmentID) || input.BundleIdentifier == "" || len(input.BundleIdentifier) > 255 || input.ExpectedVersion == "" || len(input.ExpectedVersion) > 255 || input.Package.Validate() != nil {
		return Delivery{}, ErrInvalidDelivery
	}
	if session.SelectedGrant != nil && (!catalogue.checked || catalogue.assigned || catalogue.scheduled || catalogue.selfService || agent != nil || len(accepted) != 0) {
		return Delivery{}, ErrForbidden
	}
	// The catalogue delivers what an Owner or Admin approved. Any other package
	// comes from the caller, who then needs the authority to add software.
	capability := authz.SoftwareManage
	if catalogue.checked {
		capability = authz.OperationsCreate
	}
	enrolment, _ := canonicalid.Read(input.EnrolmentID)
	id, commandUUID := catalogue.id, heldCommandUUID(catalogue.id)
	if id == uuid.Nil {
		id, commandUUID = uuid.New(), uuid.NewString()
	}
	commandID := uuid.New()
	queueID := uuid.New()
	manifestID, err := NewID()
	if err != nil {
		return Delivery{}, err
	}
	manifestURL := service.manifestOrigin + "/mdm/v1/applications/" + manifestID + "/manifest"
	manifest, err := input.Package.Manifest(input.BundleIdentifier, input.ExpectedVersion)
	if err != nil {
		return Delivery{}, ErrInvalidDelivery
	}
	raw, err := installCommand(commandUUID, manifestURL)
	if err != nil {
		return Delivery{}, ErrInvalidDelivery
	}
	if input.HostedOrigin != "" {
		// Only a catalogue delivery is hosted, and never with chunk hashes.
		if !catalogue.checked || agent != nil || len(accepted) > 0 || len(input.Package.Chunks) != 0 || !ValidHostedOrigin(input.HostedOrigin) {
			return Delivery{}, ErrInvalidDelivery
		}
		manifestURL, raw = input.HostedOrigin+hostedManifestLocator(id), HostedCommandBody()
	}
	chunks := make([]string, 0, len(input.Package.Chunks))
	for _, chunk := range input.Package.Chunks {
		chunks = append(chunks, fmt.Sprintf("%x", chunk[:]))
	}
	chunksJSON, err := json.Marshal(chunks)
	if err != nil {
		return Delivery{}, err
	}
	var delivery Delivery
	err = func() error {
		if scope == nil {
			scope, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if errors.Is(err, pgx.ErrNoRows) {
				// Discovery found no enrolment before the target lock prefix.
				// This branch returns immediately; it never takes target locks
				// after authority locks. A used key has the same recheck.
				if input.IdempotencyKey != "" {
					if authErr := requireCreateAuthority(ctx, tx, session, capability); authErr != nil {
						return authErr
					}
				}
				return ErrNotFound
			} else if err != nil {
				return err
			}
		} else if err = scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
			return err
		}
		if catalogue.selfService || catalogue.scheduled {
			// The disjoint offer and standing producers checked their own
			// recorded intent in this transaction, not a caller's identity.
			if (catalogue.selfService && catalogue.scheduled) || session.ID != "" || session.UserID != "" || session.AgentGrant != nil || len(accepted) > 0 || agent != nil {
				return ErrForbidden
			}
		} else if len(accepted) > 0 {
			if len(accepted) != 1 || accepted[0].Require(tx, scope, "app") != nil {
				return ErrForbidden
			}
		} else if err := requireCreateAuthority(ctx, tx, session, capability); err != nil {
			return err
		}
		var rights *int64
		const activeRights = `SELECT r.rights_mask FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.id=$1 AND e.enabled AND NOT e.checked_out`
		if catalogue.scheduled {
			// The target prefix already locked these rows. Do not upgrade
			// the enrolment row lock behind the group/endpoint locks.
			err = tx.QueryRow(ctx, activeRights+` AND e.user_channel_id IS NULL AND d.authentication_generation IS NOT NULL`, enrolment).Scan(&rights)
		} else {
			err = tx.QueryRow(ctx, activeRights+` FOR UPDATE OF e,d`, enrolment).Scan(&rights)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return deliveryReadFailure{cause: err}
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return deliveryReadFailure{cause: err}
		}
		if catalogue.scheduled && target.Platform != "macos" {
			return ErrForbidden
		}
		right, err := mdmschema.RequiredAccessRight("InstallEnterpriseApplication", target)
		if err != nil {
			return ErrInvalidDelivery
		}
		verificationRight, err := mdmschema.RequiredAccessRight("InstalledApplicationList", target)
		if err != nil || rights == nil || !mdmschema.AllowsAccessRight(*rights, right) || !mdmschema.AllowsAccessRight(*rights, verificationRight) {
			return ErrForbidden
		}
		var generation uuid.UUID
		if agent != nil {
			generation, err = requireAgentEvidence(ctx, tx, enrolment, target)
			if err != nil {
				return err
			}
			step := SequenceStep(input.BundleIdentifier)
			if step == StepHomebrew {
				// Only the declarative route reports the installer receipt the
				// agent waits for, and only the approved release may go.
				if !target.Supervised {
					return ErrHomebrewRoute
				}
				if err := requireHomebrewPin(ctx, tx, input); err != nil {
					return err
				}
			}
			if target.Supervised {
				if held, err := holdForPrerequisiteTx(ctx, tx, session, input, step, id, enrolment, generation, manifestURL, chunksJSON, agent); err != nil || held {
					return err
				}
				var useID *uuid.UUID
				if session.AgentGrant != nil {
					useID = &session.AgentGrant.UseID
				}
				return service.createNativeAgentTx(ctx, tx, scope, &session, input, id, generation, manifestURL, manifest, chunksJSON, useID, agent)
			}
		}
		var pos int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&pos); err != nil {
			return err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		var useID *uuid.UUID
		if session.AgentGrant != nil {
			useID = &session.AgentGrant.UseID
		}
		receipt := requesterOf(session)
		// Preserve the publisher on the delivery receipt. A published
		// assignment authorises its own commands for its lifetime.
		var origin commandorigin.Origin
		switch {
		case len(accepted) > 0 || catalogue.assigned:
			origin = commandorigin.Automatic("published app assignment")
		case catalogue.selfService:
			origin = commandorigin.Automatic("device self-service")
		case catalogue.scheduled:
			origin = catalogue.origin
		case receipt.user != nil:
			origin = commandorigin.Personal(*receipt.user, session.TokenUseID(), capability)
		default:
			return ErrForbidden
		}
		if err := commandorigin.Insert(ctx, tx, origin, commandID, commandUUID, "InstallEnterpriseApplication", raw, now.Add(commandTTL)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)VALUES($1,$2,$3,$4,'queued')`, queueID, enrolment, commandID, pos); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,chunk_size,chunk_sha256s,bundle_identifier,expected_version,requested_at,requested_by_user_id,requested_by_session_id,requested_by_agent_use_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,0),$10::jsonb,$11,$12,$13,$14,$15,$16)`, id, enrolment, commandUUID, manifestURL, manifest, input.Package.URL, input.Package.SHA256[:], input.Package.Size, input.Package.ChunkSize, chunksJSON, input.BundleIdentifier, input.ExpectedVersion, now, receipt.user, receipt.session, receipt.agentUse); err != nil {
			return err
		}
		if input.HostedOrigin != "" {
			if err := mdmdb.New(tx).RecordMDMHostedPackageDelivery(ctx, pgtype.UUID{Bytes: id, Valid: true}); err != nil {
				return err
			}
		}
		delivery = Delivery{ID: id.String(), CommandUUID: commandUUID, ManifestURL: manifestURL, BundleIdentifier: input.BundleIdentifier, ExpectedVersion: input.ExpectedVersion, State: "pending", RequestedAt: now.UTC()}
		if session.AgentGrant != nil && agent == nil && !catalogue.checked {
			if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
				return err
			}
		}
		if agent != nil {
			if err := insertAgentDelivery(ctx, tx, useID, input, id, generation, "command", &id, nil, manifestURL, manifest, chunksJSON, now); err != nil {
				return err
			}
			*agent = agentResult(delivery, "command", &commandUUID, nil)
		}
		return nil
	}()
	return delivery, err
}

// Manifest returns the immutable bytes retained with the delivery, addressed
// only by a random 128-bit manifest identifier. It never regenerates a body.
func (service *Service) Manifest(ctx context.Context, manifestID string) ([]byte, error) {
	response, err := service.ReadManifest(ctx, manifestID)
	return response.Body, err
}

// ManifestResponse carries the retained bytes and whether the delivery is a
// standing vendor one whose authority must be checked on every origin read.
type ManifestResponse struct {
	Body           []byte
	StandingVendor bool
}

// ReadManifest reads the retained bytes and their delivery class in one snapshot.
func (service *Service) ReadManifest(ctx context.Context, manifestID string) (ManifestResponse, error) {
	if service == nil || service.pool == nil || !validManifestID(manifestID) {
		return ManifestResponse{}, ErrNotFound
	}
	var response ManifestResponse
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		candidate, err := readManifest(ctx, tx, manifestID)
		if err != nil {
			return err
		}
		if candidate.enterprise.Valid {
			var unavailable bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_package_catalogue_delivery_owners own
 JOIN mdm_enterprise_application_deliveries d ON d.id=own.delivery_id
 LEFT JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 WHERE d.id=$1 AND (q.state='cancelled' OR (own.retired_at IS NOT NULL AND q.sent_at IS NULL)
 OR EXISTS (`+observation.LivePatcherTitleClaimsSQL+`
  AND claim.enrolment_id=d.enrolment_id AND lower(item.target_bundle_identifier)=lower(d.bundle_identifier))))`, candidate.enterprise).Scan(&unavailable); err != nil {
				return err
			}
			if unavailable {
				return ErrNotFound
			}
			now, err := storepkg.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			standing, allowed, err := observation.StandingVendorManifestAllows(ctx, tx, candidate.enterprise.Bytes, now)
			if err != nil {
				return err
			}
			if !allowed {
				return ErrNotFound
			}
			response.StandingVendor = standing
		}
		response.Body = candidate.body
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return ManifestResponse{}, ErrNotFound
	}
	if err != nil {
		return ManifestResponse{}, ErrInvalidDelivery
	}
	return response, nil
}

type manifestCandidate struct {
	enterprise pgtype.UUID
	body       []byte
}

func readManifest(ctx context.Context, tx pgx.Tx, manifestID string) (manifestCandidate, error) {
	// Keep this extraction identical to the two manifest identity indexes.
	// URLs and bodies remain immutable evidence; today's origin is not read authority.
	// Two is a closed cardinality discriminator, not a delivery/retention budget:
	// even identical bodies under duplicate identities must fail closed.
	rows, err := tx.Query(ctx, `SELECT enterprise_id, manifest FROM (
		(SELECT id AS enterprise_id, manifest FROM mdm_enterprise_application_deliveries
		 WHERE substring(manifest_url FROM '^https://[^/?#@]+/mdm/v1/applications/([0-9a-f]{32})/manifest$')=$1
		   AND definition_delivery_id IS NULL LIMIT 2)
		UNION ALL
		(SELECT NULL::uuid, manifest FROM mdm_agent_package_deliveries
		 WHERE substring(manifest_url FROM '^https://[^/?#@]+/mdm/v1/applications/([0-9a-f]{32})/manifest$')=$1 AND route='declaration' LIMIT 2)
	) candidates LIMIT 2`, manifestID)
	if err != nil {
		return manifestCandidate{}, err
	}
	defer rows.Close()
	var candidate manifestCandidate
	count := 0
	for rows.Next() {
		count++
		if err := rows.Scan(&candidate.enterprise, &candidate.body); err != nil {
			return manifestCandidate{}, err
		}
	}
	if rows.Err() != nil || count != 1 || len(candidate.body) == 0 || len(candidate.body) > 1<<20 {
		return manifestCandidate{}, ErrInvalidDelivery
	}
	return candidate, nil
}

func validManifestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, character := range id {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func installCommand(commandUUID, manifestURL string) ([]byte, error) {
	if !canonicalUUID(commandUUID) || !validOrigin(strings.TrimSuffix(manifestURL, "/manifest")) {
		return nil, ErrInvalidDelivery
	}
	return plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "InstallEnterpriseApplication", "ManifestURL": manifestURL}})
}
func canonicalUUID(value string) bool { return canonicalid.Valid(value) }
func validOrigin(value string) bool   { parsed, err := urlParse(value); return err == nil && parsed }
func urlParse(value string) (bool, error) {
	// Keep the same strict URL contract as Package without accepting paths,
	// credentials, queries or fragments for a server-origin setting.
	p, err := url.Parse(value)
	if err != nil {
		return false, err
	}
	return p.Scheme == "https" && p.Host != "" && p.User == nil && p.RawQuery == "" && p.Fragment == "", nil
}
func requireCreate(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability) error {
	user, userErr := canonicalid.Read(session.UserID)
	sid, sidErr := canonicalid.Read(session.ID)
	if session.Scope != authz.GeneralSession || userErr != nil || sidErr != nil {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return fmt.Errorf("enterprise application authority unavailable: %w", err)
	}
	if capability == authz.SoftwareManage {
		if err := auth.RequireFleetSessionCapability(ctx, tx, user, sid, now, authz.SoftwareManage, false); err != nil {
			return ErrForbidden
		}
		return nil
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, user, sid, now, capability); err != nil {
		return ErrForbidden
	}
	return nil
}

// SweepVerificationDeadlines closes a delivery only after its post-ack
// verification window. An acknowledgement cannot become installed here.
func SweepVerificationDeadlines(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	if pool == nil {
		return 0, ErrInvalidDelivery
	}
	type expiredDelivery struct {
		id               uuid.UUID
		enrolmentID      uuid.UUID
		catalogueAttempt bool
	}
	var count int64
	err := storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
UPDATE mdm_enterprise_application_deliveries AS d
SET verification_state='not-installed', verified_at=clock_timestamp()
WHERE d.verification_state='acknowledged'
  AND d.verification_deadline IS NOT NULL
  AND d.verification_deadline <= clock_timestamp()
RETURNING d.id, d.enrolment_id, EXISTS (SELECT 1 FROM mdm_package_catalogue_delivery_attempts a WHERE a.delivery_id = d.id)`)
		if err != nil {
			return err
		}
		var expired []expiredDelivery
		for rows.Next() {
			var item expiredDelivery
			if err := rows.Scan(&item.id, &item.enrolmentID, &item.catalogueAttempt); err != nil {
				rows.Close()
				return err
			}
			expired = append(expired, item)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		count = int64(len(expired))
		for _, item := range expired {
			if !item.catalogueAttempt {
				continue
			}
			if err := notification.RecordSubjectInTx(ctx, tx, notification.CatalogueDeliveryFailed, item.id.String(), &notification.Ref{Kind: notification.SubjectEnrolment, ID: item.enrolmentID.String()}, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}
