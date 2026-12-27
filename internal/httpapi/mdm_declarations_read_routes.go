package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// MDMDeclarationsReadRoutesConfig binds authentication and data to ONE
// installation database. There is no row-level tenant identifier in the MDM
// schema: isolation is the installation's pool, not a caller-selected tenant.
// Keeping the pool private to the mounted route prevents split auth/data stores.
type MDMDeclarationsReadRoutesConfig struct {
	Pool           *pgxpool.Pool
	ExpectedOrigin string
	MaximumItems   uint64
	// Limits is the Owner API bounds source (api/admin-api-limits.v1.json). Only
	// the per-declaration assignments read uses it: pageItems, cursorUtf8Bytes
	// and responseBytes. The zero value means the embedded source.
	Limits adminapi.Limits
}

type MDMDeclarationsRead struct {
	Status string               `json:"status"`
	ReadAt time.Time            `json:"readAt"`
	Items  []MDMDeclarationRead `json:"items"`
}

type MDMDeclarationRead struct {
	ID                string                         `json:"id"`
	Identifier        string                         `json:"identifier"`
	Class             string                         `json:"class"`
	Type              string                         `json:"type"`
	Origin            string                         `json:"origin"`
	RevisionID        *string                        `json:"revisionId"`
	ConfiguredAt      *time.Time                     `json:"configuredAt"`
	AssignmentsStatus string                         `json:"assignmentsStatus"`
	Assignments       []MDMDeclarationReadAssignment `json:"assignments"`
}

// The channel report cursors are neither declaration send times nor proof of
// application. No configured payload, asset URL, credential or revision token
// is exposed here.
// Ownership is "cohort" when a cohort materialised the row, "all-devices" when
// a fleet-wide assignment did (a direct unassignment of either is refused), and
// "direct" otherwise.
type MDMDeclarationReadAssignment struct {
	EnrolmentID               string     `json:"enrolmentId"`
	AssignedAt                time.Time  `json:"assignedAt"`
	Ownership                 string     `json:"ownership"`
	Channel                   string     `json:"channel"`
	ObservationStatus         string     `json:"observationStatus"`
	LastReportAt              *time.Time `json:"lastReportAt"`
	LastFullReportAt          *time.Time `json:"lastFullReportAt"`
	ManifestRecomputeFailedAt *time.Time `json:"manifestRecomputeFailedAt"`
	EvidenceDeviceID          *string    `json:"evidenceDeviceId"`
	DeviceName                *string    `json:"deviceName"`
	// The last payload response written for this assignment in the current
	// authentication generation, irrespective of the intended or reported revision.
	SentAt         *time.Time `json:"sentAt"`
	SentRevisionID *string    `json:"sentRevisionId"`
	// Reported is what the device's latest declarative status report says about
	// THIS declaration on this enrolment, from the report's current authentication
	// generation. It is null until the device has reported on the enrolment.
	Reported *MDMDeclarationReadReported `json:"reported"`
}

// MDMDeclarationReadReported is the device-reported state of one declaration
// (Apple's management.declarations status item). State is the server's
// classification against the current revision (pending, stale-token, invalid,
// inactive or matched); Active, Valid and Reasons are the device's own words.
// It carries no server token.
type MDMDeclarationReadReported struct {
	State string `json:"state"`
	// RevisionID identifies the stored revision that the device reported, not
	// the one currently configured. Unknown or ambiguous tokens give null.
	RevisionID *string                    `json:"revisionId"`
	Active     *bool                      `json:"active"`
	Valid      *string                    `json:"valid"`
	Reasons    []MDMDeclarationReadReason `json:"reasons"`
	ObservedAt *time.Time                 `json:"observedAt"`
}

// MDMDeclarationReadReason is one device-reported reason: its code, its text
// and the structured details dictionary Apple's status reasons can carry (null
// when the device sent none). Details is shown as reported except that a member
// whose key name is secret-bearing is replaced by "[masked]".
type MDMDeclarationReadReason struct {
	Code        string          `json:"code"`
	Description string          `json:"description"`
	Details     json.RawMessage `json:"details"`
}

type mdmDeclarationsReadRoutes struct {
	config  MDMDeclarationsReadRoutesConfig
	browser ownerEnrollmentRoutes
}

func MountMDMDeclarationsReadRoutes(router chi.Router, config MDMDeclarationsReadRoutesConfig) error {
	if router == nil || config.Pool == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.MaximumItems == 0 || config.MaximumItems > 100 {
		return errors.New("MDM declarations read requires an installation pool, canonical HTTPS origin and bounded collection")
	}
	if config.Limits == (adminapi.Limits{}) {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			return err
		}
		config.Limits = limits
	}
	if config.Limits.PageItems == 0 || config.Limits.CursorUTF8Bytes == 0 || config.Limits.ResponseBytes == 0 || config.Limits.PageItems >= math.MaxInt64 || config.Limits.CursorUTF8Bytes >= math.MaxInt64 || config.Limits.ResponseBytes >= math.MaxInt64 {
		return errors.New("MDM declarations read requires bounded assignment pages")
	}
	routes := mdmDeclarationsReadRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: auth.NewStore(config.Pool), expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/mdm/declarations", agentOperation{authz.FleetRead, routes.list})
	router.Method(http.MethodGet, "/api/v1/mdm/declarations/{declarationId}/document", agentOperation{authz.OperationsCreate, routes.document})
	router.Method(http.MethodGet, "/api/v1/mdm/declarations/{declarationId}/assignments", agentOperation{authz.FleetRead, routes.assignments})
	router.Method(http.MethodGet, "/api/v1/mdm/profile-targets/{profileId}", agentOperation{authz.OperationsRead, routes.profileTargets})
	router.Method(http.MethodGet, "/api/v1/mdm/declaration-drift", agentOperation{authz.FleetRead, routes.driftVerdicts})
	return nil
}

func (routes mdmDeclarationsReadRoutes) list(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !emptyBody(r) || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var declarationID *uuid.UUID
	if r.URL.RawQuery != "" {
		value, present := strings.CutPrefix(r.URL.RawQuery, "declarationId=")
		id, valid := canonicalid.Parse(value)
		if !present || !valid {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		declarationID = &id
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := routes.read(r.Context(), session, declarationID)
	if err != nil {
		if errors.Is(err, errMDMDeclarationsReadForbidden) {
			writeFailure(w, FailureSet{Authorization: err})
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	body, err := json.Marshal(result)
	if err != nil || len(body) > 4<<20 {
		writeFailure(w, FailureSet{Dependency: errors.New("MDM declarations read exceeds response bound")})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(body))
}

var errMDMDeclarationsReadForbidden = errors.New("MDM declarations read is forbidden")

// Configuration evidence uses a name from a unique confirmed agent link
// or the device channel's DeviceInformation result. The joins are at most one
// row per enrolment and never replace its typed identity.
const deliveryDeviceNameSQL = `COALESCE(NULLIF(btrim(endpoint.name), ''), CASE WHEN jsonb_typeof(name_fact.value) = 'string'
  THEN NULLIF(btrim(name_fact.value #>> '{}'), '') END)`

const deliveryDeviceNameJoinsSQL = `
LEFT JOIN mdm_agent_device_correlations correlation ON correlation.device_channel_id = enrolment.device_channel_id
LEFT JOIN managed_endpoints endpoint ON endpoint.id = correlation.agent_device_id AND correlation.status='verified'
  AND (SELECT count(*) FROM mdm_agent_device_correlations other WHERE other.agent_device_id = correlation.agent_device_id) = 1
LEFT JOIN mdm_enrolments device_enrolment ON device_enrolment.normalised_id = enrolment.device_channel_id AND device_enrolment.user_channel_id IS NULL
LEFT JOIN mdm_inventory_facts name_fact ON name_fact.enrolment_id = device_enrolment.id AND name_fact.path = '` + mdminventory.DeviceNamePath + `'`

func (routes mdmDeclarationsReadRoutes) read(ctx context.Context, session auth.Session, declarationID *uuid.UUID) (MDMDeclarationsRead, error) {
	result := MDMDeclarationsRead{Status: "empty", Items: []MDMDeclarationRead{}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := store.WithTx(ctx, routes.config.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		// Existing FleetRead includes owner/admin/operator/auditor. No fresh mutation
		// proof, new capability, or copied role matrix belongs on a read route.
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); err != nil {
			return errMDMDeclarationsReadForbidden
		}
		result.ReadAt = now.UTC()
		rows, err := tx.Query(ctx, `SELECT declaration.id::text, declaration.identifier, declaration.declaration_class,
   declaration.declaration_type, declaration.origin, revision.id::text, revision.created_at, revision.server_token
   FROM mdm_declarations declaration
   LEFT JOIN mdm_declaration_revisions revision ON revision.id = declaration.current_revision_id AND revision.declaration_id = declaration.id
   WHERE declaration.archived_at IS NULL AND ($2::uuid IS NULL OR declaration.id = $2)
   ORDER BY declaration.identifier, declaration.id LIMIT $1`, routes.config.MaximumItems+1, declarationID)
		if err != nil {
			return err
		}
		tokens := []*string{}
		for rows.Next() {
			item := MDMDeclarationRead{AssignmentsStatus: "empty", Assignments: []MDMDeclarationReadAssignment{}}
			var token *string
			if err := rows.Scan(&item.ID, &item.Identifier, &item.Class, &item.Type, &item.Origin, &item.RevisionID, &item.ConfiguredAt, &token); err != nil {
				rows.Close()
				return err
			}
			result.Items = append(result.Items, item)
			tokens = append(tokens, token)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if uint64(len(result.Items)) > routes.config.MaximumItems {
			result.Status = "partial"
			result.Items = result.Items[:routes.config.MaximumItems]
		} else if len(result.Items) > 0 {
			result.Status = "complete"
		}
		if len(result.Items) == 0 {
			return nil
		}
		ids, keys, names := []string{}, []string{}, []string{}
		for _, item := range result.Items {
			if item.RevisionID == nil {
				result.Status = "partial"
			}
			ids = append(ids, item.ID)
			keys = append(keys, declarationReportKey(item.Class))
			names = append(names, item.Identifier)
		}
		// Bound each declaration independently, before joining its delivery and
		// status evidence. The ordinal returns each row to its original declaration.
		// The ingest timestamps describe the report the cursor names, so they are
		// shown only when that report belongs to the device channel's current
		// authentication generation; a pre-wipe report leaves the assignment
		// unavailable (AGENT-NOTES.md, "MDM authentication-generation evidence").
		rows, err = tx.Query(ctx, `SELECT h.position,assignment.enrolment_id::text, assignment.created_at,
    CASE WHEN assignment.cohort_workload_id IS NOT NULL THEN 'cohort' WHEN assignment.standing_assignment_id IS NOT NULL THEN 'all-devices' ELSE 'direct' END,
    CASE WHEN enrolment.user_channel_id IS NULL THEN 'device' ELSE 'user' END,
    CASE WHEN `+statusfacts.CurrentGenerationLastReportPredicate("ingest")+` THEN ingest.last_report_at END,
    CASE WHEN `+statusfacts.CurrentGenerationFullReportPredicate("ingest")+` THEN ingest.last_full_report_at END,
    CASE WHEN `+statusfacts.CurrentGenerationManifestFailurePredicate("ingest")+` THEN ingest.manifest_recompute_failed_at END,
    endpoint.id::text,
    `+deliveryDeviceNameSQL+`,
    sent.sent_at, sent.revision_id::text,
    rep.item, rep.observed_at, `+builderread.DeclarationStateSQL(`h.report_key`)+`,
    (SELECT CASE WHEN count(*) = 1 THEN min(revision.id::text) END
     FROM mdm_declaration_revisions revision
     WHERE revision.declaration_id = assignment.declaration_id
       AND jsonb_typeof(rep.item -> 'server-token') = 'string'
       AND revision.server_token = rep.item ->> 'server-token')
    FROM unnest($1::text[], $3::text[], $4::text[], $5::text[]) WITH ORDINALITY
      AS h(declaration_id,server_token,report_key,identifier,position)
    CROSS JOIN LATERAL (
      SELECT a.* FROM mdm_declaration_assignments a
      WHERE a.declaration_id=h.declaration_id::uuid
      ORDER BY a.created_at,a.id LIMIT $2
    ) assignment
    JOIN mdm_enrolments enrolment ON enrolment.id = assignment.enrolment_id
    JOIN mdm_devices device ON device.device_channel_id = enrolment.device_channel_id
    LEFT JOIN mdm_declaration_status_ingest ingest ON ingest.enrolment_id = enrolment.id
    `+deliveryDeviceNameJoinsSQL+`
    LEFT JOIN LATERAL (
      SELECT dispatch.sent_at, dispatch.revision_id
      FROM mdm_declaration_dispatches dispatch
      JOIN mdm_declaration_revisions revision ON revision.id = dispatch.revision_id AND revision.declaration_id = assignment.declaration_id
      WHERE dispatch.assignment_id = assignment.id AND dispatch.authentication_generation = device.authentication_generation
      ORDER BY dispatch.sent_at DESC, dispatch.revision_id DESC LIMIT 1) sent ON true
    LEFT JOIN LATERAL (
      SELECT e.item, f.observed_at
      FROM mdm_declaration_status_facts f
      CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(f.value -> h.report_key) = 'array' THEN f.value -> h.report_key ELSE '[]'::jsonb END
      ) WITH ORDINALITY AS e(item, ordinal)
      WHERE f.enrolment_id = assignment.enrolment_id AND f.path = 'management.declarations'
        AND `+statusfacts.UsableStatusFactPredicate("f")+`
        AND e.item ->> 'identifier' = h.identifier
      ORDER BY e.ordinal DESC LIMIT 1) rep ON true
    ORDER BY h.position,assignment.created_at,assignment.id`, ids, routes.config.MaximumItems+1, tokens[:len(ids)], keys, names)
		if err != nil {
			return err
		}
		for rows.Next() {
			var position int
			assignment := MDMDeclarationReadAssignment{ObservationStatus: "unavailable"}
			var reportedItem []byte
			var reportedAt *time.Time
			var reportedState string
			var reportedRevision *string
			if err := rows.Scan(&position, &assignment.EnrolmentID, &assignment.AssignedAt, &assignment.Ownership, &assignment.Channel, &assignment.LastReportAt, &assignment.LastFullReportAt, &assignment.ManifestRecomputeFailedAt, &assignment.EvidenceDeviceID, &assignment.DeviceName, &assignment.SentAt, &assignment.SentRevisionID, &reportedItem, &reportedAt, &reportedState, &reportedRevision); err != nil {
				rows.Close()
				return err
			}
			assignment.Reported = decodeDeclarationReported(reportedItem, reportedAt, reportedState)
			if assignment.Reported != nil {
				assignment.Reported.RevisionID = reportedRevision
			}
			if assignment.LastReportAt != nil {
				assignment.ObservationStatus = "reported"
			}
			item := &result.Items[position-1]
			item.Assignments = append(item.Assignments, assignment)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for index := range result.Items {
			item := &result.Items[index]
			if uint64(len(item.Assignments)) > routes.config.MaximumItems {
				item.AssignmentsStatus = "partial"
				item.Assignments = item.Assignments[:routes.config.MaximumItems]
				result.Status = "partial"
			} else if len(item.Assignments) > 0 {
				item.AssignmentsStatus = "complete"
			}
		}
		return nil
	})
	return result, err
}

// declarationReportKey names the status-report array carrying a declaration of
// the class; it mirrors builderread.DeclarationReportKeySQL.
func declarationReportKey(class string) string {
	switch class {
	case "activation":
		return "activations"
	case "configuration":
		return "configurations"
	case "asset":
		return "assets"
	default:
		return "management"
	}
}

// decodeDeclarationReported reads the device's reported item for one
// declaration. A missing item is null, not an empty object. Every reason is
// returned whole, and the server token is never copied.
func decodeDeclarationReported(item []byte, observedAt *time.Time, state string) *MDMDeclarationReadReported {
	if len(item) == 0 {
		return nil
	}
	var reported struct {
		Active  *bool   `json:"active"`
		Valid   *string `json:"valid"`
		Reasons []struct {
			Code        string          `json:"code"`
			Description string          `json:"description"`
			Details     json.RawMessage `json:"details"`
		} `json:"reasons"`
	}
	if json.Unmarshal(item, &reported) != nil {
		return nil
	}
	result := &MDMDeclarationReadReported{State: state, Active: reported.Active, Valid: reported.Valid, Reasons: []MDMDeclarationReadReason{}}
	if observedAt != nil {
		utc := observedAt.UTC()
		result.ObservedAt = &utc
	}
	// Every reported reason is returned whole. The stored status fact is already
	// bounded when it is ingested, so no further cap or truncation applies here.
	for _, reason := range reported.Reasons {
		result.Reasons = append(result.Reasons, MDMDeclarationReadReason{Code: reason.Code, Description: reason.Description, Details: maskedReasonDetails(reason.Details)})
	}
	return result
}

// maskedReasonDetails returns a reason's details dictionary with every member
// whose key name is secret-bearing replaced by a placeholder, at any depth. It
// reads key names and JSON kinds only, never what a value contains. Absent or
// non-object details are null; details that do not decode are withheld whole.
func maskedReasonDetails(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return json.RawMessage(`"[masked]"`)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return json.RawMessage("null")
	}
	maskReasonDetailMembers(object)
	encoded, err := json.Marshal(object)
	if err != nil {
		return json.RawMessage(`"[masked]"`)
	}
	return encoded
}

func maskReasonDetailMembers(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if auditexport.SensitiveMember(key, auditexport.ValueKind(child)) {
				typed[key] = builderread.MaskedPlaceholder
				continue
			}
			maskReasonDetailMembers(child)
		}
	case []any:
		for _, child := range typed {
			maskReasonDetailMembers(child)
		}
	}
}
