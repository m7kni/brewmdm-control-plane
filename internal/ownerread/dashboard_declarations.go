package ownerread

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// The summary and its investigation count status items, not assignments or
// distinct devices. Keep empty arrays for a known zero and malformed reports
// out of both reads. Each retained fact belongs to the current generation.
var dashboardDeclarations = `WITH ` + dashboardActiveMDM + `,
reports AS (
 SELECT active_mdm.id,active_mdm.agent_device_id,active_mdm.device_channel_id,facts.observed_at,facts.value
 FROM active_mdm
 JOIN mdm_declaration_status_facts facts ON facts.enrolment_id=active_mdm.id
 WHERE facts.path='management.declarations'
 AND ` + statusfacts.UsableStatusFactPredicate("facts") + `
 AND (jsonb_typeof(facts.value->'activations')='array'
   OR jsonb_typeof(facts.value->'configurations')='array'
   OR jsonb_typeof(facts.value->'assets')='array'
   OR jsonb_typeof(facts.value->'management')='array')
), invalid AS (
 SELECT reports.id, reports.agent_device_id, reports.device_channel_id, reports.observed_at,
        category.class, category.rank, declaration.ordinal, declaration.item->>'identifier' AS identifier
 FROM reports
 CROSS JOIN LATERAL (VALUES
  (1,'activation',reports.value->'activations'),
  (2,'configuration',reports.value->'configurations'),
  (3,'asset',reports.value->'assets'),
  (4,'management',reports.value->'management')
 ) category(rank,class,items)
 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(category.items)='array' THEN category.items ELSE '[]'::jsonb END)
 WITH ORDINALITY declaration(item,ordinal)
 WHERE declaration.item->>'valid'='invalid' AND COALESCE(declaration.item->>'identifier','')<>''
), named AS (
 SELECT invalid.*, COALESCE(NULLIF(btrim(d.display_name),''), NULLIF(d.declaration_type,''), 'MDM '||invalid.class) AS name
 FROM invalid
 LEFT JOIN mdm_declarations d ON d.identifier=invalid.identifier AND d.declaration_class=invalid.class
)`

const declarationOrder = " ORDER BY observed_at DESC,id,rank,ordinal"

type InvalidDeclarationRow struct {
	EnrolmentID string    `json:"enrolmentId"`
	Device      string    `json:"device"`
	Name        string    `json:"name"`
	Class       string    `json:"class"`
	Identifier  string    `json:"identifier"`
	ObservedAt  time.Time `json:"observedAt"`
}
type InvalidDeclarationPage struct {
	Total int64                   `json:"total"`
	Items []InvalidDeclarationRow `json:"items"`
}

func (service *Service) InvalidDeclarations(ctx context.Context, session auth.Session, offset int64) (InvalidDeclarationPage, error) {
	page := InvalidDeclarationPage{Items: []InvalidDeclarationRow{}}
	err := service.withAuthorizedReadSnapshot(ctx, session, authz.FleetRead, true, func(tx pgx.Tx, rights readPermissions) error {
		if !rights.Has(authz.FleetRead) {
			return ErrForbidden
		}
		rows, err := tx.Query(ctx, dashboardDeclarations+`,
   page AS (SELECT * FROM named `+declarationOrder+` LIMIT $1 OFFSET $2)
   SELECT page.id::text,COALESCE(NULLIF(btrim(endpoint.name),''),
     CASE WHEN jsonb_typeof(fact.value)='string' THEN NULLIF(btrim(fact.value #>> '{}'),'') END,
     NULLIF(device.model_identifier,''),NULLIF(device.model_family,''),'Enrolled device'),
     page.name,page.class,left(page.identifier,$3),page.observed_at, (SELECT count(*) FROM invalid)
   FROM page
   JOIN mdm_devices device ON device.device_channel_id=page.device_channel_id
   LEFT JOIN managed_endpoints endpoint ON endpoint.id=page.agent_device_id
   LEFT JOIN mdm_inventory_facts fact ON fact.enrolment_id=page.id AND fact.path='`+mdminventory.DeviceNamePath+`'
   ORDER BY page.observed_at DESC,page.id,page.rank,page.ordinal`, service.queryLimit()-1, offset, statusfacts.DeclarationEvidenceIdentifierChars)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row InvalidDeclarationRow
			if err := rows.Scan(&row.EnrolmentID, &row.Device, &row.Name, &row.Class, &row.Identifier, &row.ObservedAt, &page.Total); err != nil {
				return err
			}
			row.ObservedAt = row.ObservedAt.UTC()
			page.Items = append(page.Items, row)
		}
		if rows.Err() != nil {
			return rows.Err()
		}
		if len(page.Items) == 0 && offset > 0 {
			return tx.QueryRow(ctx, dashboardDeclarations+" SELECT count(*) FROM invalid").Scan(&page.Total)
		}
		return nil
	})
	if err != nil {
		return InvalidDeclarationPage{}, err
	}
	return page, nil
}
