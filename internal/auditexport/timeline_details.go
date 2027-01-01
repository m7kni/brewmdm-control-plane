package auditexport

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// Names are current display labels, not assertions about the time of the event.
// Identifiers remain the evidence keys. An unresolved name is omitted.
type Names struct {
	ActorUserName   string `json:"actorUserName,omitempty"`
	ActorDeviceName string `json:"actorDeviceName,omitempty"`
	ActorTokenID    string `json:"actorTokenId,omitempty"`
	ActorTokenName  string `json:"actorTokenName,omitempty"`
	SubjectName     string `json:"subjectName,omitempty"`
	SubjectKind     string `json:"subjectKind,omitempty"`
}

// Changes contains only the masked before and after values recorded by the event.
type Changes struct {
	Field  string          `json:"field,omitempty"`
	Before json.RawMessage `json:"before"`
	After  json.RawMessage `json:"after"`
}

func maskedChanges(raw json.RawMessage) *Changes {
	if len(raw) == 0 {
		return nil
	}
	var result Changes
	if json.Unmarshal(redact(raw), &result) != nil || result.Before == nil || result.After == nil {
		return nil
	}
	// Runtime settings carry the original setting key separately. Check it
	// too, so moving a value under "before" or "after" cannot bypass masking.
	if result.Field != "" && SensitiveMember(result.Field, KindUnknown) {
		result.Before, result.After = json.RawMessage(`"[redacted]"`), json.RawMessage(`"[redacted]"`)
	}
	return &result
}

func validAuditRange(from, until *time.Time) bool {
	valid := func(value *time.Time) bool {
		if value == nil {
			return true
		}
		year := value.UTC().Year()
		return year >= 1 && year <= 9999
	}
	return valid(from) && valid(until) && (from == nil || until == nil || from.Before(*until))
}

// Both range ends round up to the next representable database time. This
// preserves inclusive-from/exclusive-until comparisons at sub-microsecond edges.
func rangeBound(at *time.Time) *time.Time {
	if at == nil {
		return nil
	}
	bound := at.Truncate(time.Microsecond)
	if bound.Before(*at) {
		bound = bound.Add(time.Microsecond)
	}
	return &bound
}

func validAuditActor(actor string) bool {
	return actor == "" || actor == "system" || canonicalid.Valid(actor)
}

// Keep UUID actor selection compatible with bookmarked device actors. System
// means neither a person nor a managed endpoint was the actor.
const eventActorFilterSQL = `($7::text = ''
	OR ($7 = 'system' AND actor_user_id IS NULL AND actor_device_id IS NULL)
	OR actor_user_id = NULLIF(NULLIF($7, 'system'), '')::uuid
	OR actor_device_id = NULLIF(NULLIF($7, 'system'), '')::uuid)`

const (
	signedPackageEventSQL = `selected.event_type LIKE 'mdm.package-catalogue.%'`
	brewfileEventSQL      = `selected.event_type = 'brewfile.source-revised'`
	localCommandEventSQL  = `selected.event_type = '` + string(audit.PackageLocalCommandReported) + `'`
)

// The selected relation is already capped before these primary-key joins.
// Never use values from the event payload as names or link targets. For a typed
// object subject, a missing record must not resolve against a different kind.
const eventNameFieldsSQL = `
	COALESCE(person.display_name, ''), COALESCE(left(endpoint.name, 200), ''),
	COALESCE(CASE WHEN ` + signedPackageEventSQL + ` THEN left(subject_package.display_name, 200)
		WHEN ` + brewfileEventSQL + ` THEN left(subject_brewfile.name, 200)
		WHEN ` + localCommandEventSQL + ` THEN left(subject_endpoint.name, 200)
		ELSE COALESCE(subject_person.display_name, left(subject_endpoint.name, 200),
			CASE WHEN enrolment.id IS NOT NULL THEN COALESCE(
				CASE WHEN jsonb_typeof(device_name.value) = 'string' THEN NULLIF(left(device_name.value #>> '{}', 200), '') END,
				NULLIF(mdm_device.model_identifier, ''), 'MDM device') END,
			left(subject_group.name, 200), left(subject_operation.package_identity, 200)) END, ''),
	CASE WHEN ` + signedPackageEventSQL + ` THEN CASE WHEN subject_package.id IS NOT NULL THEN 'signed-package' ELSE '' END
		WHEN ` + brewfileEventSQL + ` THEN CASE WHEN subject_brewfile.id IS NOT NULL THEN 'brewfile' ELSE '' END
		WHEN ` + localCommandEventSQL + ` THEN CASE WHEN subject_endpoint.id IS NOT NULL THEN 'device' ELSE '' END
		WHEN subject_person.id IS NOT NULL THEN 'person'
		WHEN subject_endpoint.id IS NOT NULL THEN 'device'
		WHEN enrolment.id IS NOT NULL THEN 'enrolment'
		WHEN subject_group.id IS NOT NULL THEN 'group'
		WHEN subject_operation.id IS NOT NULL THEN 'operation' ELSE '' END`

const eventNameJoinsSQL = `
	LEFT JOIN users person ON person.id = selected.actor_user_id
	LEFT JOIN managed_endpoints endpoint ON endpoint.id = selected.actor_device_id
	LEFT JOIN users subject_person ON subject_person.id = selected.subject_id
	LEFT JOIN managed_endpoints subject_endpoint ON subject_endpoint.id = selected.subject_id
	LEFT JOIN mdm_enrolments enrolment ON enrolment.id = selected.subject_id
	LEFT JOIN mdm_devices mdm_device ON mdm_device.device_channel_id = enrolment.device_channel_id
	LEFT JOIN mdm_inventory_facts device_name ON device_name.enrolment_id = enrolment.id
		AND device_name.path = 'DeviceInformation/QueryResponses/DeviceName'
	LEFT JOIN device_groups subject_group ON subject_group.id = selected.subject_id
	LEFT JOIN operations subject_operation ON subject_operation.id = selected.subject_id AND selected.event_type LIKE 'operation.%'
	LEFT JOIN mdm_package_catalogue_items subject_package ON subject_package.id = selected.subject_id AND ` + signedPackageEventSQL + `
	LEFT JOIN brewfiles subject_brewfile ON subject_brewfile.id = selected.subject_id AND ` + brewfileEventSQL

// The console timeline alone shows the exact credential used for an event. The
// use of a configuration token names no person, so its owner must be the actor.
// Window exports keep their original metadata and never join the credential ledger.
const timelineActorAttributionFieldsSQL = `COALESCE(credential.id::text, ''), COALESCE(credential.name, '')`

const timelineActorAttributionJoinsSQL = `
	LEFT JOIN api_agent_domain_events domain ON domain.event_id = selected.id
	LEFT JOIN api_token_audit_events agent_use ON agent_use.id = domain.use_event_id
		AND agent_use.operation = 'use'
	LEFT JOIN api_tokens credential ON credential.id = agent_use.actor_token_id
		AND COALESCE(agent_use.actor_user_id, credential.created_by_user_id) = selected.actor_user_id`

const revisionIDPattern = `^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`

// The cancellation record has a closed queue-only payload. Report its
// cause only for a paired change by the same actor at the same instant
// in the same transaction. Manual cancellations have no such change.
// Project fixed labels only, never the rule, the template or the name.
const renameCancellationSQL = `(
	SELECT jsonb_build_object('field', 'Device name request', 'before', 'Queued', 'after',
		CASE cause.event_type
			WHEN 'device-group.rule.changed' THEN 'Cancelled by a device group rule change'
			WHEN 'access.user.device-scope.changed' THEN 'Cancelled by a device access change'
			WHEN 'settings.runtime.changed' THEN 'Cancelled by a device name template change'
		END)
	FROM audit_events cause
	WHERE cause.occurred_at = selected.occurred_at AND cause.actor_user_id = selected.actor_user_id
		AND cause.xmin = (SELECT xmin FROM audit_events WHERE id = selected.id)
		AND (cause.event_type IN ('device-group.rule.changed', 'access.user.device-scope.changed')
			OR (cause.event_type = 'settings.runtime.changed' AND cause.data->>'key' = '` + secrettarget.NameTemplateKey + `'))
	ORDER BY cause.id LIMIT 1)`

// Admit only explicit pairs from these record classes. Revision pairs contain
// only identifiers or revision numbers, never the contents of a revision.
const eventChangesSQL = `CASE
	WHEN selected.event_type = 'mdm.command.cancelled' THEN ` + renameCancellationSQL + `
	WHEN octet_length(payload.data::text) > 4096 THEN NULL
	WHEN selected.event_type = 'settings.runtime.changed' AND payload.data ?& ARRAY['before', 'after']
		THEN jsonb_build_object('field', payload.data->>'key', 'before', payload.data->'before', 'after', payload.data->'after')
	WHEN selected.event_type = 'package.taxonomy.override.changed' AND payload.data ?& ARRAY['beforeTags', 'afterTags']
		THEN jsonb_build_object('before', payload.data->'beforeTags', 'after', payload.data->'afterTags')
	WHEN selected.event_type = 'mdm.update-latest.hold-acknowledged' AND payload.data ?& ARRAY['beforeDeadline', 'afterDeadline']
		THEN jsonb_build_object('before', payload.data->'beforeDeadline', 'after', payload.data->'afterDeadline')
	WHEN selected.event_type = 'mdm.package-catalogue.revision-promoted'
		AND (payload.data->>'previousRevisionId') COLLATE "C" ~ '` + revisionIDPattern + `'
		AND (payload.data->>'revisionId') COLLATE "C" ~ '` + revisionIDPattern + `'
		THEN jsonb_build_object('field', 'Package revision ID', 'before', payload.data->'previousRevisionId', 'after', payload.data->'revisionId')
	WHEN selected.event_type = 'brewfile.source-revised'
		AND jsonb_typeof(payload.data->'previousRevision') = 'number'
		AND jsonb_typeof(payload.data->'configurationRevision') = 'number'
		THEN jsonb_build_object('field', 'Brewfile source revision', 'before', payload.data->'previousRevision', 'after', payload.data->'configurationRevision') END`

// PersonOption exposes only an audit filter key and its display label.
type PersonOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ValidPeopleSearch accepts a bounded literal search, not a SQL pattern.
func ValidPeopleSearch(search string) bool {
	return len(search) <= 200 && utf8.ValidString(search) && !strings.ContainsRune(search, 0)
}

// People returns a bounded picker page for the audit reader, including disabled
// accounts whose historical audit events remain visible. No email is decrypted.
func (service *Service) People(ctx context.Context, search string) ([]PersonOption, error) {
	if service == nil || service.pool == nil || ctx == nil || !ValidPeopleSearch(search) {
		return nil, ErrInvalidRequest
	}
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, timelineReadBudget)
	defer cancel()
	fail := func(stage obs.ReadStage, cause error) ([]PersonOption, error) {
		return nil, service.unavailable(caller, ctx, obs.ReadSurfaceAuditTimeline, stage, cause)
	}
	release, err := service.admitTimeline(ctx)
	if err != nil {
		return fail(obs.ReadStageAdmission, err)
	}
	defer release()
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fail(obs.ReadStageBegin, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '1500ms'`); err != nil {
		return fail(obs.ReadStageConfigure, err)
	}
	actor, agent := auth.AdmittedAgent(ctx)
	if agent {
		if err := auth.RequireAgentGrant(ctx, tx, actor, authz.AuditRead, false); err != nil {
			return nil, err
		}
	}
	search = strings.TrimSpace(search)
	rows, err := tx.Query(ctx, `SELECT id::text, COALESCE(display_name, id::text) FROM users
		WHERE $1::text = '' OR strpos(lower(display_name), lower($1)) > 0 OR id::text = $1
		ORDER BY lower(display_name) NULLS LAST, id LIMIT $2`, search, TimelinePageSize)
	if err != nil {
		return fail(obs.ReadStagePage, err)
	}
	result, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PersonOption])
	if err != nil {
		return fail(obs.ReadStagePage, err)
	}
	if result == nil {
		result = []PersonOption{}
	}
	if agent || service.ssoProfiles == nil {
		return result, nil
	}
	if err := service.labelPeople(ctx, tx, result); err != nil && (search != "" || ctx.Err() != nil) {
		return fail(obs.ReadStagePage, err)
	}
	if search != "" {
		result, err = service.appendSSONameMatches(ctx, tx, result, search)
		if err != nil {
			return fail(obs.ReadStagePage, err)
		}
	}
	return result, nil
}
