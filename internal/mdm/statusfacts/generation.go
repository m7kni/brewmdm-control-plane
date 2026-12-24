package statusfacts

import (
	"fmt"
	"regexp"

	"github.com/google/uuid"
)

var sqlAliasPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// GenerationCurrent reports whether evidence attributed to reportGeneration
// belongs to the device channel's current authentication generation. Both sides
// must be present: an enrolment UUID survives reauthentication, and legacy NULL
// attribution stays unproven, so neither a clock, a serial match nor an equal
// UUID can establish currentness. A nil on either side is never current.
func GenerationCurrent(deviceGeneration, reportGeneration *uuid.UUID) bool {
	return deviceGeneration != nil && reportGeneration != nil && *deviceGeneration == *reportGeneration
}

// CurrentGenerationFactPredicate returns a SQL boolean expression that is true
// only when the mdm_declaration_status_facts row aliased factAlias was written
// by a report of its device channel's current authentication generation.
// Aggregate and per-device reads put it in the WHERE or JOIN condition of the
// fact they classify, so a fact reported before a wipe and re-enrolment drops
// out of the read (unknown or pending) instead of counting as current. It is
// the SQL form of GenerationCurrent.
//
// factAlias must be a plain lower-case identifier; anything else panics because
// the alias is spliced into the statement text.
func CurrentGenerationFactPredicate(factAlias string) string {
	if !sqlAliasPattern.MatchString(factAlias) {
		panic("statusfacts: invalid SQL alias " + factAlias)
	}
	return fmt.Sprintf(`EXISTS (
 SELECT 1 FROM mdm_declaration_status_reports generation_report
 JOIN mdm_enrolments generation_enrolment ON generation_enrolment.id=generation_report.enrolment_id
 JOIN mdm_devices generation_device ON generation_device.device_channel_id=generation_enrolment.device_channel_id
 WHERE generation_report.id=%[1]s.report_id AND generation_report.enrolment_id=%[1]s.enrolment_id
 AND generation_device.authentication_generation IS NOT NULL
 AND generation_report.authentication_generation=generation_device.authentication_generation)`, factAlias)
}

// DeclarationItemErrorPath is the internal, non-wire projection of an explicit
// management.declarations item error. Its value is null; its report retains the
// error details, and the ordinary declaration fact retains its prior report.
const DeclarationItemErrorPath = "management.declarations[unavailable]"

// UsableStatusFactPredicate qualifies the fact's generation and hides the
// retained declaration value while an item error has made it unavailable.
// Other status items keep the usual generation-only behaviour.
func UsableStatusFactPredicate(factAlias string) string {
	return CurrentGenerationFactPredicate(factAlias) + `
 AND CASE ` + factAlias + `.path
   WHEN '` + DeclarationItemErrorPath + `' THEN false
   WHEN 'management.declarations' THEN NOT EXISTS (
     SELECT 1 FROM mdm_declaration_status_facts declaration_error
     WHERE declaration_error.enrolment_id=` + factAlias + `.enrolment_id
       AND declaration_error.path='` + DeclarationItemErrorPath + `'
       AND ` + CurrentGenerationFactPredicate("declaration_error") + `)
   ELSE true END`
}

// CurrentCapabilitiesExpression returns the stored capability document only
// while its retained fact has current report provenance. An unrelated new report
// cannot revive capabilities retained from an earlier authentication.
func CurrentCapabilitiesExpression(enrolmentAlias string) string {
	if !sqlAliasPattern.MatchString(enrolmentAlias) {
		panic("statusfacts: invalid SQL alias " + enrolmentAlias)
	}
	return `CASE WHEN EXISTS (SELECT 1 FROM mdm_declaration_status_facts capability
 WHERE capability.enrolment_id=` + enrolmentAlias + `.id AND capability.path='management.client-capabilities'
 AND ` + CurrentGenerationFactPredicate("capability") + `) THEN ` + enrolmentAlias + `.ddm_client_capabilities ELSE '{}'::jsonb END`
}

// CurrentGenerationManifestFailurePredicate qualifies the ingest failure cursor,
// not just its last report. Ingest resets carried failures on generation changes.
func CurrentGenerationManifestFailurePredicate(ingestAlias string) string {
	if !sqlAliasPattern.MatchString(ingestAlias) {
		panic("statusfacts: invalid SQL alias " + ingestAlias)
	}
	return fmt.Sprintf(`EXISTS (%s
 AND generation_report.id=%s.last_report_id AND generation_report.enrolment_id=%s.enrolment_id
 AND %s.authentication_generation=generation_device.authentication_generation)`, generationReportFrom, ingestAlias, ingestAlias, ingestAlias)
}

// generationReportFrom is the shared tail of the report predicates: a report row
// of the enrolment aliased by the caller whose authentication generation equals
// the device channel's current, non-NULL one.
const generationReportFrom = ` SELECT 1 FROM mdm_declaration_status_reports generation_report
 JOIN mdm_enrolments generation_enrolment ON generation_enrolment.id=generation_report.enrolment_id
 JOIN mdm_devices generation_device ON generation_device.device_channel_id=generation_enrolment.device_channel_id
 WHERE generation_device.authentication_generation IS NOT NULL
 AND generation_report.authentication_generation=generation_device.authentication_generation`

// CurrentGenerationLastReportPredicate returns a SQL boolean expression that is
// true only when the report the mdm_declaration_status_ingest row aliased
// ingestAlias names as its last report was written in its device channel's
// current authentication generation. The ingest timestamps describe that report,
// so a read that shows last_report_at puts this in a CASE, never in a WHERE that
// would drop the enrolment.
//
// ingestAlias must be a plain lower-case identifier; anything else panics.
func CurrentGenerationLastReportPredicate(ingestAlias string) string {
	if !sqlAliasPattern.MatchString(ingestAlias) {
		panic("statusfacts: invalid SQL alias " + ingestAlias)
	}
	return fmt.Sprintf(`EXISTS (%[2]s
 AND generation_report.id=%[1]s.last_report_id AND generation_report.enrolment_id=%[1]s.enrolment_id)`, ingestAlias, generationReportFrom)
}

// CurrentGenerationFullReportPredicate returns a SQL boolean expression that is
// true only when last_full_report_at of the mdm_declaration_status_ingest row
// aliased ingestAlias can describe a full report of the current authentication
// generation: the last report is current and a current-generation report with
// FullReport=true exists. last_full_report_at survives partial reports, so the
// last report being current does not by itself attest to it. A full report is
// applied on first receipt and a later replay never advances the timestamp, so
// once such a report exists the timestamp is at or after it.
//
// ingestAlias must be a plain lower-case identifier; anything else panics.
func CurrentGenerationFullReportPredicate(ingestAlias string) string {
	return fmt.Sprintf(`%[2]s AND EXISTS (%[3]s
 AND generation_report.enrolment_id=%[1]s.enrolment_id AND generation_report.report->'FullReport'='true'::jsonb)`, ingestAlias, CurrentGenerationLastReportPredicate(ingestAlias), generationReportFrom)
}
