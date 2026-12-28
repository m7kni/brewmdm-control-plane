package statusfacts

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PackageObservation is one entry in the server's typed package.list projection.
// Identifier is the installer's package identifier, not an app bundle ID.
type PackageObservation struct {
	Identifier            string    `json:"identifier"`
	DeclarationIdentifier string    `json:"declaration-identifier"`
	Version               *string   `json:"version"`
	State                 *string   `json:"state"`
	ObservedAt            time.Time `json:"observedAt"`
	ReportID              string    `json:"reportId"`
}

// InstalledVersion returns the reported installer version only for an installed
// package. It is not an observation of an app's version.
func (p PackageObservation) InstalledVersion() *string {
	if p.State != nil && *p.State == "installed" && p.Version != nil && *p.Version != "" {
		return p.Version
	}
	return nil
}

// PackageList contains the entries of one proven enrolment's package status.
type PackageList []PackageObservation

// PackageList decodes a reported or partial package list from the typed status
// projection. The caller is responsible for selecting the enrolment and its
// current authentication generation before decoding.
func (item Item) PackageList() (PackageList, error) {
	if item.StatusItem != "package.list" || (item.State != "reported" && item.State != "partial") {
		return nil, nil
	}
	var packages PackageList
	if err := json.Unmarshal(item.Value, &packages); err != nil {
		return nil, err
	}
	return packages, nil
}

// InstalledWithEmptyRemoval verifies one installation from an invalid list
// read by ReadEnrolmentWithAvailability. Never search backwards: the list,
// retained entry and current raw fact must all name the same observation.
// A later error can leave an older installed entry inside an invalid list.
func (item Item) InstalledWithEmptyRemoval(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, declaration, identifier, version string, publishedAt time.Time) (*PackageObservation, error) {
	if item.StatusItem != "package.list" || item.State != "invalid" || item.ReportID == nil || item.ObservedAt == nil {
		return nil, nil
	}
	var retained PackageList
	if err := json.Unmarshal(item.Value, &retained); err != nil {
		return nil, err
	}
	entry := retained.ForDeclaration(declaration, publishedAt)
	if entry == nil || entry.Identifier != identifier || entry.InstalledVersion() == nil || *entry.Version != version ||
		entry.ReportID != *item.ReportID || !entry.ObservedAt.Equal(*item.ObservedAt) {
		return nil, nil
	}
	// The canonical report is content-deduplicated. Its first receipt, not
	// just a later application of those bytes, must postdate publication.
	// An older digest can be reapplied between two applications of this
	// patch. Only full reports have a last-application clock. Refuse any
	// competing package evidence, even from before publication. An earlier
	// empty incremental list carries no changes.
	// Check the envelope of every report, including the retained one. The
	// projection decodes struct fields case-insensitively, whereas JSONB
	// paths are exact. Only accept known keys and a single package encoding.
	// Match precisely the two-element incremental patch, in either order.
	var verified bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_declaration_status_facts fact
 JOIN mdm_declaration_status_reports r ON r.id=fact.report_id AND r.enrolment_id=fact.enrolment_id
 CROSS JOIN LATERAL (SELECT COALESCE(r.report #> '{StatusItems,package,list}', r.report #> '{StatusItems,package.list}') AS patch,
   '{"identifier":"","_removed":true}'::jsonb AS marker) source
 WHERE fact.enrolment_id=$1 AND fact.report_id=$2 AND fact.observed_at=$3 AND fact.observed_at<=clock_timestamp()
 AND fact.status_item='package.list' AND fact.path='package.list[' || $4::text || ']'
 AND `+CurrentGenerationFactPredicate("fact")+`
 AND r.received_at>$5 AND r.received_at<=fact.observed_at
 AND NOT EXISTS (
   SELECT 1 FROM mdm_declaration_status_reports other
   WHERE other.enrolment_id=r.enrolment_id AND other.authentication_generation=r.authentication_generation
   AND (CASE
     WHEN jsonb_typeof(other.report->'StatusItems') IS DISTINCT FROM 'object' THEN true
     WHEN jsonb_typeof(other.report->'Errors') IS DISTINCT FROM 'array' THEN true
     ELSE other.report - ARRAY['StatusItems','Errors','FullReport'] <> '{}'::jsonb
       OR other.report->'StatusItems' ?& ARRAY['package','package.list']
       OR (other.report ? 'FullReport' AND jsonb_typeof(other.report->'FullReport') <> 'boolean')
       OR EXISTS (
         SELECT 1 FROM jsonb_array_elements(other.report->'Errors') AS errors(item)
         WHERE CASE WHEN jsonb_typeof(item->'StatusItem')='string' THEN
           item - ARRAY['StatusItem','Reasons'] <> '{}'::jsonb
           OR item->>'StatusItem' IN ('','package.list')
           OR (item ? 'Reasons' AND jsonb_typeof(item->'Reasons') <> 'array')
         ELSE true END)
     END
     OR (other.report->'FullReport'='true'::jsonb AND (other.received_at>=r.received_at OR NOT EXISTS (
       SELECT 1 FROM mdm_declaration_status_ingest ingest
       WHERE ingest.enrolment_id=r.enrolment_id AND ingest.authentication_generation=r.authentication_generation
       AND ingest.last_full_report_at<r.received_at)))
     OR (other.id<>r.id AND other.report->'StatusItems' ?| ARRAY['package','package.list'] AND (
       other.received_at>=r.received_at OR COALESCE(other.report #> '{StatusItems,package,list}',
         other.report #> '{StatusItems,package.list}') IS DISTINCT FROM '[]'::jsonb))))
 AND r.report->'Errors'='[]'::jsonb AND COALESCE(r.report->'FullReport','false'::jsonb)='false'::jsonb
 AND source.patch IN (jsonb_build_array(fact.value,source.marker),jsonb_build_array(source.marker,fact.value))
 AND fact.value-'name'=jsonb_build_object('identifier',$4::text,'declaration-identifier',$6::text,'version',$7::text,'state','installed')
 AND (NOT (fact.value ? 'name') OR jsonb_typeof(fact.value->'name')='string')
 )`, enrolment, entry.ReportID, entry.ObservedAt, identifier, publishedAt, declaration, version).Scan(&verified)
	if err != nil || !verified {
		return nil, err
	}
	return entry, nil
}

// ForDeclaration returns the unique package observation attributed to the
// exact configuration after publication. Apple does not report a server token,
// so a configuration identifier must not be reused to deliver a different
// package revision. An ambiguous list supplies no matching observation.
// Compare the entry's own timestamp: a later incremental report can leave an
// older entry in the projection.
func (packages PackageList) ForDeclaration(identifier string, publishedAt time.Time) *PackageObservation {
	if identifier == "" || publishedAt.IsZero() {
		return nil
	}
	var observation *PackageObservation
	for i := range packages {
		if packages[i].DeclarationIdentifier != identifier {
			continue
		}
		if observation != nil {
			return nil
		}
		observation = &packages[i]
	}
	if observation == nil || !observation.ObservedAt.After(publishedAt) {
		return nil
	}
	return observation
}
