package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type Choice struct {
	ID         string     `json:"id"`
	Kind       Kind       `json:"kind"`
	Name       string     `json:"name"`
	RevisionID string     `json:"revisionId,omitempty"`
	UpdatedAt  *time.Time `json:"updatedAt,omitempty"`
}
type DeviceChoice struct {
	ID      string      `json:"id"`
	Name    string      `json:"name"`
	Profile ProfileRole `json:"profile"`
}
type GroupChoice struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	MemberCount *uint64 `json:"memberCount"`
}
type Choices struct {
	Groups    []GroupChoice  `json:"groups"`
	Workloads []Proposal     `json:"workloads"`
	Sources   []Choice       `json:"sources"`
	Devices   []DeviceChoice `json:"devices"`
	Complete  bool           `json:"complete"`
	AsOf      time.Time      `json:"asOf"`
}

func (s *Service) Choices(ctx context.Context, session auth.Session) (Choices, error) {
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	result := Choices{Sources: []Choice{}, Devices: []DeviceChoice{}, Complete: true, Groups: []GroupChoice{}, Workloads: []Proposal{}}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := s.readAuthority(ctx, tx, session); err != nil {
			return err
		}
		var err error
		result.AsOf, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		// The general choices read also serves operators without library access.
		showRevision := s.rolloutReadAuthority(ctx, tx, session) == nil
		rows, err := tx.Query(ctx, `SELECT id::text,kind,name,revision,updated FROM (
 SELECT id,'profile' kind,COALESCE(NULLIF(display_name,''),profile_identifier) name,id::text revision,created_at updated FROM mdm_profiles WHERE archived_at IS NULL
 UNION ALL SELECT d.id,CASE WHEN d.declaration_type LIKE 'com.apple.configuration.softwareupdate.%' THEN 'update-policy' ELSE 'declaration' END,d.identifier,COALESCE(r.id::text,''),r.created_at
 FROM mdm_declarations d LEFT JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id AND r.declaration_id=d.id WHERE d.origin='operator' AND d.archived_at IS NULL
 UNION ALL SELECT id,'app',bundle_identifier||' '||expected_version,'',NULL FROM mdm_enterprise_application_deliveries WHERE definition_delivery_id IS NULL
 ) choices ORDER BY kind,id LIMIT $1`, signedBound(s.limits.PageItems)+1)
		if err != nil {
			return err
		}
		for rows.Next() {
			var choice Choice
			if err = rows.Scan(&choice.ID, &choice.Kind, &choice.Name, &choice.RevisionID, &choice.UpdatedAt); err != nil {
				rows.Close()
				return err
			}
			if !showRevision || choice.Kind == UpdateWorkload {
				choice.RevisionID, choice.UpdatedAt = "", nil
			}
			result.Sources = append(result.Sources, choice)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if uint64(len(result.Sources)) > s.limits.PageItems {
			result.Sources = result.Sources[:s.limits.PageItems]
			result.Complete = false
		}
		rows, err = tx.Query(ctx, `SELECT e.id,COALESCE(d.serial_number,e.id::text) FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE d.platform='macos' AND e.enrolment_type IN ('device','user-enrollment-device') ORDER BY e.id LIMIT $1`, signedBound(s.limits.PageItems)+1)
		if err != nil {
			return err
		}
		type deviceName struct {
			id   uuid.UUID
			name string
		}
		devices := []deviceName{}
		for rows.Next() {
			var device deviceName
			if err = rows.Scan(&device.id, &device.name); err != nil {
				rows.Close()
				return err
			}
			devices = append(devices, device)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if uint64(len(devices)) > s.limits.PageItems {
			devices = devices[:s.limits.PageItems]
			result.Complete = false
		}
		result.Groups = append(result.Groups, GroupChoice{ID: groups.AllMacOSDevices, Name: "All devices (macOS)"})
		groupRows, err := tx.Query(ctx, `SELECT id,name FROM device_groups ORDER BY id LIMIT $1`, signedBound(s.limits.PageItems))
		if err != nil {
			return err
		}
		var groupIDs []uuid.UUID
		for groupRows.Next() {
			var id uuid.UUID
			var name string
			if err = groupRows.Scan(&id, &name); err != nil {
				groupRows.Close()
				return err
			}
			groupIDs = append(groupIDs, id)
			result.Groups = append(result.Groups, GroupChoice{ID: id.String(), Name: name})
		}
		err = groupRows.Err()
		groupRows.Close()
		if err != nil {
			return err
		}
		if uint64(len(result.Groups)) > s.limits.PageItems {
			result.Groups = result.Groups[:s.limits.PageItems]
			groupIDs = groupIDs[:len(result.Groups)-1] // Built-in choice occupies one slot.
			result.Complete = false
		}
		if len(groupIDs) > 0 {
			counts, err := groups.MemberCountsTx(ctx, tx, session, result.AsOf, authz.OperationsRead, groupIDs)
			if err != nil && !errors.Is(err, groups.ErrForbidden) {
				return err
			}
			for i, id := range groupIDs {
				if count, ok := counts[id]; ok {
					result.Groups[i+1].MemberCount = &count
				}
			}
		}
		workloads, err := tx.Query(ctx, `SELECT r.body FROM mdm_cohort_desired_heads head JOIN mdm_cohort_desired_revisions r ON r.id=head.revision_id WHERE NOT EXISTS(SELECT 1 FROM mdm_configuration_withdrawal_receipts withdrawal WHERE withdrawal.publication_id=head.publication_id) ORDER BY head.workload_id LIMIT $1`, signedBound(s.limits.Workloads)+1)
		if err != nil {
			return err
		}
		for workloads.Next() {
			var raw []byte
			if err = workloads.Scan(&raw); err != nil {
				workloads.Close()
				return err
			}
			var body Body
			if json.Unmarshal(raw, &body) != nil {
				workloads.Close()
				return ErrUnavailable
			}
			body.Proposal.Revision = ""
			result.Workloads = append(result.Workloads, body.Proposal)
		}
		err = workloads.Err()
		workloads.Close()
		if err != nil {
			return err
		}
		if uint64(len(result.Workloads)) > s.limits.Workloads {
			result.Workloads = result.Workloads[:s.limits.Workloads]
			result.Complete = false
		}
		if len(devices) == 0 {
			return nil
		}
		ids := make([]uuid.UUID, len(devices))
		for i, device := range devices {
			ids[i] = device.id
		}
		roles, err := readProfileRoles(ctx, tx, ids)
		if err != nil {
			return err
		}
		for _, device := range devices {
			result.Devices = append(result.Devices, DeviceChoice{ID: device.id.String(), Name: device.name, Profile: roles[device.id].role})
		}
		return nil
	})
	return result, err
}
func (s *Service) AnnotateRole(ctx context.Context, session auth.Session, id, role string) error {
	if !canonicalid.Valid(id) {
		return ErrInvalid
	}
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	return AnnotateProfileRole(ctx, s.pool, session, uuid.MustParse(id), role)
}
func (s *Service) ReconcilePublication(ctx context.Context, session auth.Session, id string) (Publication, error) {
	if !canonicalid.Valid(id) {
		return Publication{}, ErrInvalid
	}
	var actor, sid uuid.UUID
	if session.AgentGrant == nil {
		var err error
		if actor, sid, err = sessionIDs(session); err != nil {
			return Publication{}, err
		}
	}
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.timeouts(ctx, tx); err != nil {
			return err
		}
		if session.AgentGrant != nil {
			// The grant and its issuing Owner are rechecked and locked through
			// commit; the use is linked to the publication it reconciles.
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
				return ErrForbidden
			}
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_cohort_publications WHERE id=$1)`, id).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return auth.RecordAgentResource(ctx, tx, id)
			}
			return nil
		}
		_, err := requirePublisher(ctx, tx, actor, sid)
		return err
	})
	if err != nil {
		return Publication{}, err
	}
	if session.AgentGrant != nil {
		read := *session.AgentGrant
		read.Capability = authz.OperationsRead
		session.AgentGrant = &read
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT o.id::text FROM mdm_cohort_publication_decisions decision JOIN mdm_cohort_outbox o ON o.id=decision.authority_outbox_id JOIN mdm_cohort_target_heads h ON h.authority_outbox_id=o.id WHERE decision.publication_id=$1 AND o.state='pending' ORDER BY o.id::text LIMIT $2`, id, signedBound(s.limits.PageItems))
	if err != nil {
		return Publication{}, err
	}
	ids := []string{}
	for rows.Next() {
		var item string
		if err = rows.Scan(&item); err != nil {
			rows.Close()
			return Publication{}, err
		}
		ids = append(ids, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return Publication{}, err
	}
	// The admitted use is already linked to the publication above. Pending work
	// materialises under the accepted Owner authority, so its nested writers
	// must not link a second effect to the same use.
	materialise := auth.WithoutAdmittedAgent(ctx)
	for _, item := range ids {
		if err = s.MaterialiseOne(materialise, item); err != nil {
			return Publication{}, err
		}
	}
	if err = s.RefreshObservations(ctx, id); err != nil {
		return Publication{}, err
	}
	return s.Publication(ctx, session, id)
}

// Reconcile is one bounded maintenance pass. The server's existing runner owns
// its cadence and lifecycle; no background task is started by the domain.
func (s *Service) Reconcile(ctx context.Context) error {
	operation, cancel := s.operationContext(ctx)
	defer cancel()
	soft := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if operation.Err() != nil || ordinaryContention(err) {
			return nil
		}
		return err
	}
	if err := s.MaterialisePending(operation); err != nil {
		return soft(err)
	}
	if err := s.RefreshObservations(operation, ""); err != nil {
		return soft(err)
	}
	if err := s.reconcileRollouts(operation); err != nil {
		return soft(err)
	}
	// Page and wall-clock bounds both apply. Multiple eligible pages can drain
	// a busy ledger without imposing an artificial rows-per-cadence growth cap.
	for operation.Err() == nil {
		count, err := s.PruneMovements(operation)
		if err != nil {
			return soft(err)
		}
		if count < signedBound(s.limits.CleanupItems) {
			return nil
		}
	}
	return soft(operation.Err())
}
