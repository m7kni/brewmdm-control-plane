package appconfig

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// TargetRow is a value-free projection for the assignment picker and delivery
// readback. ID is the cursor (an assignment or enrolment ID, or a group ID).
// TargetID always names the device enrolment or group, never a command.
type TargetRow struct {
	ID                   uuid.UUID `json:"id"`
	TargetID             uuid.UUID `json:"targetId"`
	Kind                 string    `json:"targetKind"`
	Label                string    `json:"label"`
	State                string    `json:"state"`
	DeliveryChannel      *string   `json:"deliveryChannel"`
	DesiredRevision      *int64    `json:"desiredRevision"`
	AcknowledgedRevision *int64    `json:"acknowledgedRevision"`
}

type TargetPage struct {
	Items []TargetRow `json:"items"`
	Next  *uuid.UUID  `json:"next,omitempty"`
}

// Targets reads one page of assignments, current-authentication deliveries, or
// the groups and enrolments the operator can select. No payload is projected.
func (s *Service) Targets(ctx context.Context, actor auth.Session, bundle, view string, after uuid.UUID) (TargetPage, error) {
	user, _, err := auth.OperationIdentity(actor)
	if err != nil {
		return TargetPage{}, ErrForbidden
	}
	if !validBundle(bundle) || !slices.Contains([]string{"deliveries", "assignments", "groups", "enrolments"}, view) {
		return TargetPage{}, ErrInvalid
	}
	out := TargetPage{Items: []TargetRow{}}
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		resolvedActor, err := auth.ResolveActorForSession(ctx, tx, actor, now, authz.OperationsCreate, auth.LockNone)
		if err != nil {
			return authorityError(err)
		}
		qualified, err := auth.QualifyForList(ctx, tx, resolvedActor, auth.CapabilityOperation("mdm.appconfig.targets", authz.OperationsCreate))
		if err != nil {
			return authorityError(err)
		}
		rows, err := tx.Query(ctx, `WITH request AS (SELECT $1::text AS bundle,$2::text AS view,$3::uuid AS actor,$4::uuid[] AS ids,$5::uuid AS after),
 access_scope AS MATERIALIZED (
  SELECT fleet, group_id FROM public.access_rows($3::uuid, $4::uuid[], false, NULL::uuid[])
 ),
 result AS (
 SELECT a.id,COALESCE(a.group_id,a.enrolment_id) AS target_id,CASE WHEN a.group_id IS NULL THEN 'enrolment' ELSE 'group' END AS kind,
 COALESCE(g.name,NULLIF(d.serial_number,''),a.enrolment_id::text) AS label,'assigned' AS state,
 NULL::bigint AS desired_revision,NULL::bigint AS acknowledged_revision,NULL::text AS delivery_channel,NULL::uuid AS declarative_intent
 FROM request r JOIN mdm_app_config_assignments a ON r.view='assignments' AND a.bundle_identifier=r.bundle AND a.removed_at IS NULL AND a.id>r.after
 LEFT JOIN device_groups g ON g.id=a.group_id LEFT JOIN mdm_enrolments e ON e.id=a.enrolment_id LEFT JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 WHERE CASE WHEN a.group_id IS NOT NULL THEN public.access_group(r.actor, r.ids, false, NULL::uuid[], a.group_id, NULL::bigint)
   ELSE public.access_enrolment(r.actor, r.ids, false, NULL::uuid[], a.enrolment_id) END
 UNION ALL
 SELECT t.enrolment_id,t.enrolment_id,'enrolment',COALESCE(NULLIF(d.serial_number,''),t.enrolment_id::text),
 CASE WHEN t.ddm_conflict THEN 'ddm-conflict'
 WHEN t.acknowledged_intent_id=t.intent_id AND t.desired_revision IS NULL THEN 'cleared'
 WHEN t.acknowledged_intent_id=t.intent_id THEN 'acknowledged'
 WHEN q.state='acknowledged' THEN 'failed'
 WHEN q.state='parked' AND q.park_reason='app-config-variable-unresolved' THEN 'variable-unresolved'
 WHEN q.state IS NOT NULL THEN q.state
 WHEN t.desired_revision IS NULL THEN 'unassigned' ELSE 'ineligible' END,t.desired_revision,CASE WHEN NOT t.ddm_conflict THEN t.acknowledged_revision END,
 CASE WHEN t.ddm_conflict THEN 'declarative' ELSE 'imperative' END,CASE WHEN t.ddm_conflict THEN t.intent_id END
 FROM request r JOIN mdm_app_config_targets t ON r.view='deliveries' AND t.bundle_identifier=r.bundle AND t.enrolment_id>r.after
 JOIN mdm_enrolments e ON e.id=t.enrolment_id AND e.enabled AND NOT e.checked_out
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=t.authentication_generation
 LEFT JOIN mdm_app_config_commands c ON c.intent_id=t.intent_id LEFT JOIN mdm_enrolment_queue q ON q.id=c.queue_id
 WHERE EXISTS (SELECT 1 FROM access_scope WHERE fleet)
   OR EXISTS (SELECT 1 FROM access_scope sc JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE dm.enrolment_id=t.enrolment_id)
   OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations corr JOIN access_scope sc ON NOT sc.fleet JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE corr.device_channel_id=e.device_channel_id AND corr.status='verified' AND dm.endpoint_id=corr.agent_device_id)
 UNION ALL
 SELECT g.id,g.id,'group',g.name,'selectable',NULL,NULL,NULL,NULL FROM request r JOIN device_groups g ON r.view='groups' AND g.id>r.after
 WHERE EXISTS (SELECT 1 FROM access_scope sc WHERE sc.fleet OR sc.group_id=g.id)
 UNION ALL
 SELECT e.id,e.id,'enrolment',COALESCE(NULLIF(d.serial_number,''),e.id::text),'selectable',NULL,NULL,NULL,NULL
 FROM request r JOIN mdm_enrolments e ON r.view='enrolments' AND e.id>r.after AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation IS NOT NULL
 WHERE EXISTS (SELECT 1 FROM access_scope WHERE fleet)
   OR EXISTS (SELECT 1 FROM access_scope sc JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE dm.enrolment_id=e.id)
   OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations corr JOIN access_scope sc ON NOT sc.fleet JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE corr.device_channel_id=e.device_channel_id AND corr.status='verified' AND dm.endpoint_id=corr.agent_device_id)
 ) SELECT id,target_id,kind,label,state,desired_revision,acknowledged_revision,delivery_channel,declarative_intent
 FROM result ORDER BY id LIMIT $6`, bundle, view, user, qualified, after, s.pageItems+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		intents := make(map[uuid.UUID]uuid.UUID)
		for rows.Next() {
			if uint64(len(out.Items)) == s.pageItems {
				out.Next = &out.Items[len(out.Items)-1].ID
				break
			}
			var row TargetRow
			var intent *uuid.UUID
			if err := rows.Scan(&row.ID, &row.TargetID, &row.Kind, &row.Label, &row.State, &row.DesiredRevision, &row.AcknowledgedRevision, &row.DeliveryChannel, &intent); err != nil {
				return err
			}
			if intent != nil {
				intents[row.ID] = *intent
			}
			out.Items = append(out.Items, row)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range out.Items {
			row := &out.Items[i]
			if intent, ok := intents[row.ID]; ok {
				if err := projectDeclarativeDelivery(ctx, tx, bundle, row, intent); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return out, err
}

// Publication is a server manifest fact, not evidence of a download or of
// application on the device. Read only metadata, in the page's snapshot.
func projectDeclarativeDelivery(ctx context.Context, tx pgx.Tx, bundle string, row *TargetRow, intent uuid.UUID) error {
	managed, err := managedInstall(ctx, tx, row.TargetID, bundle)
	if err != nil || managed.Install == uuid.Nil {
		return err // The Settings veto alone supplies no declarative delivery authority.
	}
	current, err := readDesired(ctx, tx, row.TargetID, bundle)
	if err != nil {
		return err
	}
	matches := current.Valid && row.DesiredRevision != nil && current.Int64 == *row.DesiredRevision
	row.DesiredRevision = nil
	if current.Valid {
		row.DesiredRevision = &current.Int64
	}
	// managedInstall verified the app declaration's origin in this snapshot.
	var hasReference, published bool
	err = tx.QueryRow(ctx, `SELECT COALESCE(cr.payload->>'LegacyAppConfigAssetReference','')<>'', EXISTS (
 SELECT FROM mdm_declarations asset
 JOIN mdm_declaration_assignments a ON a.declaration_id=asset.id AND a.enrolment_id=m.enrolment_id AND a.cohort_workload_id IS NULL
 JOIN mdm_declaration_revisions ar ON ar.id=asset.current_revision_id
 JOIN mdm_declaration_assets file ON file.declaration_id=asset.id AND file.content_type='application/plist' AND file.content_key_version IS NOT NULL
 JOIN mdm_declarations act ON act.identifier=cfg.identifier||'.activation'
 JOIN mdm_declaration_revisions actr ON actr.id=act.current_revision_id
 WHERE asset.identifier=cr.payload->>'LegacyAppConfigAssetReference'
 AND asset.declaration_type='com.apple.asset.data' AND asset.origin=cfg.origin AND asset.archived_at IS NULL
 AND starts_with(asset.identifier,cfg.identifier||'.config.'||$4::uuid::text||'.'||$5::uuid::text||'.')
 AND NOT EXISTS(SELECT FROM mdm_declaration_assignments other WHERE other.declaration_id=asset.id AND other.enrolment_id<>m.enrolment_id)
 AND (m.manifest#>'{Declarations,Configurations}') @> jsonb_build_array(jsonb_build_object('Identifier',cfg.identifier,'ServerToken',cr.server_token))
 AND (m.manifest#>'{Declarations,Activations}') @> jsonb_build_array(jsonb_build_object('Identifier',act.identifier,'ServerToken',actr.server_token))
 AND (m.manifest#>'{Declarations,Assets}') @> jsonb_build_array(jsonb_build_object('Identifier',asset.identifier,'ServerToken',ar.server_token))
 ) FROM mdm_declarations cfg JOIN mdm_declaration_revisions cr ON cr.id=cfg.current_revision_id
 LEFT JOIN mdm_enrolment_declaration_manifests m ON m.enrolment_id=$1
 WHERE cfg.id=$2 AND cr.id=$3`, row.TargetID, managed.Declaration, managed.Revision, managed.Generation, intent).Scan(&hasReference, &published)
	if err != nil {
		return err
	}
	switch {
	case !current.Valid && !hasReference:
		row.State = "unassigned"
	case matches && published:
		row.State = "published"
	default:
		// No reason is recorded when the declarative publisher parks. Do not
		// infer a variable failure from missing or superseded publication.
		row.State = "pending"
	}
	return nil
}
