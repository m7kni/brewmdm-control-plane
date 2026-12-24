package mirrormaterialization

import (
	"context"
	"net/url"
	"path"
	"strings"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// MirrorPinsPath serves a materialiser-authenticated snapshot of known online objects.
const MirrorPinsPath = "/api/v1/homebrew-mirror-pins"

const (
	// PinAssignedSnapshot protects an object of an active endpoint's current
	// assignment: the newest one published to it, or the one it last reported.
	PinAssignedSnapshot = "assigned-snapshot"
	// PinInFlightOperation protects an object admitted to a current, unfinished attempt.
	PinInFlightOperation = "in-flight-operation"
	// PinMaterialisationJob protects an object whose valid publication job has not completed.
	PinMaterialisationJob = "materialisation-job"
	// PinRollbackWindow protects an object of an assignment an active endpoint has
	// moved on from, until the rollback window in the limits manifest has passed
	// since the endpoint reported its newer assignment in effect.
	PinRollbackWindow = "rollback-window"
)

// MirrorPins identifies known flat online objects and their pin reasons. An
// empty reason array covers the online assignments only, not offline generations.
type MirrorPins struct {
	InstanceID string              `json:"instanceId"`
	ObservedAt time.Time           `json:"observedAt"`
	Objects    map[string][]string `json:"objects"`
}

// MirrorObjectDigest recognises the flat digest-addressed online layout.
func MirrorObjectDigest(name string) (string, bool) {
	digest, ok := strings.CutPrefix(name, "sha256:")
	return digest, ok && validSHA256(digest)
}

// ReadMirrorPins validates the materialiser authority before deriving a fresh snapshot.
func (service *Service) ReadMirrorPins(ctx context.Context, token []byte, base string) (MirrorPins, error) {
	if service == nil || service.repository == nil || !validPinsBase(base) {
		return MirrorPins{}, ErrInvalidInput
	}
	var pins MirrorPins
	err := service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		authority, err := tx.AuthorizeMaterialiser(ctx, token)
		if err != nil {
			return err
		}
		pins, err = tx.ReadMirrorPins(ctx, authority, base)
		return err
	})
	return pins, err
}

func validPinsBase(base string) bool {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.String() != base ||
		!strings.HasSuffix(u.Path, "/") || strings.ContainsAny(u.Path, "%\\") || path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") && u.Path != "/" {
		return false
	}
	return !strings.Contains(u.Path, "/.")
}

func (transaction *postgresTransaction) ReadMirrorPins(ctx context.Context, authority MaterialiserAuthority, base string) (MirrorPins, error) {
	instance, err := canonicalid.Read(authority.InstanceID)
	if err != nil {
		return MirrorPins{}, ErrUnauthorized
	}
	limits := adminapi.MirrorRetentionLimitsV1()
	limit := limits.MaximumObjects
	rollbackSeconds := int64(limits.RollbackWindow / time.Second)
	// All pin reasons and the observation timestamp come from one statement
	// after credential authorisation, not a separately maintained pin table.
	// An endpoint's current assignment is the newest one targeting it (what it
	// resolves next) and the one it last reported; both are pinned. An older
	// assignment stays pinned while the endpoint has not reported its newest
	// assignment in effect, and then for the rollback window after the later of
	// its supersession and that report. Withdrawal removes the assigned pin,
	// but retains rollback pins until the exact clear (or a newer assignment's
	// effective report) and the rollback window.
	rows, err := transaction.tx.Query(ctx, `
		WITH jobs AS (
			SELECT job.*, substring(job.mirror_url FROM length($2::text)+1) AS name
			FROM mirror_materialisation_jobs AS job
			JOIN mirror_assignments AS assignment ON assignment.assignment_id=job.assignment_id
			WHERE assignment.instance_id=$1 AND starts_with(job.mirror_url,$2)
			  AND substring(job.mirror_url FROM length($2::text)+1) ~ '^sha256:[0-9a-f]{64}$'
		), endpoint_assignments AS (
			SELECT target.endpoint_id, assignment.assignment_id, assignment.assignment_revision, assignment.assignment_digest,
				max(assignment.assignment_revision) OVER (PARTITION BY target.endpoint_id) AS current_revision,
				min(assignment.created_at) OVER (PARTITION BY target.endpoint_id ORDER BY assignment.assignment_revision DESC
					ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS superseded_at
			FROM mirror_assignment_targets AS target
			JOIN mirror_assignments AS assignment ON assignment.assignment_id=target.assignment_id
			JOIN managed_endpoints AS endpoint ON endpoint.id=target.endpoint_id AND endpoint.status='active'
			WHERE assignment.instance_id=$1
		), current_assignments AS (
			SELECT target.assignment_id, target.assignment_revision, target.assignment_digest
			FROM endpoint_assignments AS target
			LEFT JOIN mirror_assignment_latest_withdrawals AS withdrawal ON withdrawal.endpoint_id=target.endpoint_id
			WHERE target.assignment_revision=target.current_revision
			  AND target.assignment_revision>COALESCE(withdrawal.assignment_revision,0)
			UNION
			SELECT state.highest_assignment_id, state.highest_assignment_revision, state.highest_assignment_digest
			FROM mirror_assignment_endpoint_state AS state
			JOIN mirror_assignment_targets AS target ON target.assignment_id=state.highest_assignment_id AND target.endpoint_id=state.endpoint_id
			JOIN managed_endpoints AS endpoint ON endpoint.id=state.endpoint_id AND endpoint.status='active'
			LEFT JOIN mirror_assignment_latest_withdrawals AS withdrawal ON withdrawal.endpoint_id=state.endpoint_id
			WHERE state.highest_assignment_revision>COALESCE(withdrawal.assignment_revision,0)
		), rollback_assignments AS (
			SELECT DISTINCT older.assignment_id, older.assignment_revision, older.assignment_digest
			FROM endpoint_assignments AS older
			LEFT JOIN mirror_assignment_latest_withdrawals AS withdrawal ON withdrawal.endpoint_id=older.endpoint_id
			 AND withdrawal.assignment_revision=older.current_revision
			LEFT JOIN mirror_assignment_endpoint_state AS state ON state.endpoint_id=older.endpoint_id
			 AND state.highest_assignment_revision=older.current_revision
			 AND (withdrawal.withdrawal_id IS NULL OR (state.effective_state='cleared'
			      AND state.highest_assignment_id=withdrawal.assignment_id AND state.highest_assignment_digest=withdrawal.assignment_digest
			      AND state.effective_at>=withdrawal.withdrawn_at))
			WHERE (older.assignment_revision<older.current_revision OR withdrawal.withdrawal_id IS NOT NULL)
			  AND (state.effective_at IS NULL OR GREATEST(older.superseded_at,withdrawal.withdrawn_at,state.effective_at)
			       >statement_timestamp()-($4::bigint*interval '1 second'))
		), active_admissions AS (
			SELECT DISTINCT job.materialisation_job_id
			FROM jobs AS job
			JOIN mirror_current_admitted_attempts AS admission
			  ON admission.materialisation_job_id=job.materialisation_job_id AND admission.materialisation_job_digest=job.materialisation_job_digest
			 AND admission.artefact_sha256=job.artefact_sha256 AND admission.mirror_url=job.mirror_url
		), objects AS (
			SELECT job.name, bool_and(job.name='sha256:' || job.artefact_sha256) AS intact,
				bool_or(current_assignment.assignment_id IS NOT NULL) AS assigned,
				bool_or(active_admission.materialisation_job_id IS NOT NULL) AS in_flight,
				bool_or(job.valid_until>statement_timestamp() AND claim.completed_at IS NULL) AS materialising,
				bool_or(rollback_assignment.assignment_id IS NOT NULL) AS rolled_back
			FROM jobs AS job
			LEFT JOIN current_assignments AS current_assignment ON current_assignment.assignment_id=job.assignment_id
			 AND current_assignment.assignment_revision=job.assignment_revision AND current_assignment.assignment_digest=job.assignment_digest
			LEFT JOIN rollback_assignments AS rollback_assignment ON rollback_assignment.assignment_id=job.assignment_id
			 AND rollback_assignment.assignment_revision=job.assignment_revision AND rollback_assignment.assignment_digest=job.assignment_digest
			LEFT JOIN active_admissions AS active_admission ON active_admission.materialisation_job_id=job.materialisation_job_id
			LEFT JOIN mirror_materialisation_job_claims AS claim ON claim.materialisation_job_id=job.materialisation_job_id
			GROUP BY job.name ORDER BY job.name LIMIT $3
		)
		SELECT statement_timestamp(), COALESCE(name,''), COALESCE(intact,true), COALESCE(assigned,false),
			COALESCE(in_flight,false), COALESCE(materialising,false), COALESCE(rolled_back,false)
		FROM (SELECT 1) AS snapshot LEFT JOIN objects ON true`, instance, base, limit+1, rollbackSeconds)
	if err != nil {
		return MirrorPins{}, ErrUnavailable
	}
	defer rows.Close()
	pins := MirrorPins{InstanceID: authority.InstanceID, Objects: make(map[string][]string)}
	for rows.Next() {
		var name string
		var intact, assigned, inFlight, materialising, rollback bool
		if err := rows.Scan(&pins.ObservedAt, &name, &intact, &assigned, &inFlight, &materialising, &rollback); err != nil {
			return MirrorPins{}, ErrUnavailable
		}
		if name == "" {
			continue
		}
		if !intact || len(pins.Objects) == limit {
			return MirrorPins{}, ErrUnavailable
		}
		reasons := []string{}
		if assigned {
			reasons = append(reasons, PinAssignedSnapshot)
		}
		if inFlight {
			reasons = append(reasons, PinInFlightOperation)
		}
		if materialising {
			reasons = append(reasons, PinMaterialisationJob)
		}
		if rollback {
			reasons = append(reasons, PinRollbackWindow)
		}
		pins.Objects[name] = reasons
	}
	if rows.Err() != nil || pins.ObservedAt.IsZero() {
		return MirrorPins{}, ErrUnavailable
	}
	pins.ObservedAt = pins.ObservedAt.UTC()
	return pins, nil
}
