package declarative

import (
	"context"
	"encoding/json"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var modelTargetVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)

const (
	modelFamilyPath     = "device.model.family"
	modelIdentifierPath = "device.model.identifier"
	modelOSPath         = "device.operating-system.family"
	modelVersionPath    = "device.operating-system.version"
)

type modelTargetAxis struct {
	present bool
	usable  bool
	value   string
}

func decodeModelTargetAxis(path string, raw []byte) modelTargetAxis {
	axis := modelTargetAxis{present: true}
	if len(raw) > 1024 || json.Unmarshal(raw, &axis.value) != nil || axis.value == "" {
		return axis
	}
	switch path {
	case modelFamilyPath:
		_, _, axis.usable = platform.ClassifyModelFamily(axis.value)
	case modelIdentifierPath:
		_, _, _, axis.usable = platform.ClassifyProduct(axis.value, "")
	case modelOSPath:
		axis.usable = platform.ReportedOperatingSystem(axis.value)
	case modelVersionPath:
		axis.usable = len(axis.value) <= 128 && modelTargetVersion.MatchString(axis.value)
	}
	return axis
}

// osAxisMatches reports whether a reported operating-system family names the
// platform's OS. Apple's status item is a free string ("such as macOS or
// iOS"); an iPad reports iPadOS, which is the iOS platform axis for an iPad
// only, never for an iPhone or a Mac.
func osAxisMatches(reported, osName, family string) bool {
	return reported == osName || reported == "iPadOS" && osName == "iOS" && family == "iPad"
}

// Applied identity may combine incremental observations. Version freshness is
// event-local: neither retained applied state nor the physical row supplies a
// fresh version after identity recovery/replacement. Only a device channel owns
// physical projection; this runs inside the existing non-replay transaction.
func recordDDMModelTarget(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, enrolmentID, generation, reportID pgtype.UUID, newReport bool, now pgtype.Timestamptz, projection StatusProjection, previousModelPaths []string, modelTargetErrorPaths []string) error {
	current := map[string]modelTargetAxis{}
	for _, item := range projection.Items {
		if targetModelPath(item.Name) {
			// A nil item value is the existing applicable status-error witness.
			// It overrides contradictory raw facts without changing raw storage.
			current[item.Name] = decodeModelTargetAxis(item.Name, item.Value)
		}
	}
	// Physical error precedence must not depend on typed registry membership or
	// its ingestion feature flag. Error-only reports are supplied unavailability,
	// not incremental omission; value-plus-error cannot confirm the same axis.
	for _, path := range projection.modelTargetErrors {
		current[path] = modelTargetAxis{present: true}
	}
	for _, path := range projection.DeletedPaths {
		if targetModelPath(path) {
			current[path] = modelTargetAxis{present: true}
		}
	}
	if projection.FullReport {
		for _, path := range previousModelPaths {
			if _, supplied := current[path]; !supplied {
				current[path] = modelTargetAxis{present: true}
			}
		}
	}
	if len(current) == 0 {
		return nil
	}
	target, err := queries.GetMDMDeclarationManifestTarget(ctx, enrolmentID)
	if err != nil {
		return err
	}
	if target.Channel != "device" {
		return nil
	}
	physical, err := queries.GetMDMPhysicalTargetForUpdate(ctx, target.DeviceChannelID)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT fact.path,fact.value FROM mdm_declaration_status_facts fact JOIN mdm_declaration_status_reports report ON report.id=fact.report_id AND report.enrolment_id=fact.enrolment_id JOIN mdm_enrolments enrolment ON enrolment.id=fact.enrolment_id JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE fact.enrolment_id=$1 AND report.authentication_generation = device.authentication_generation AND `+statusfacts.CurrentGenerationFactPredicate("fact")+` AND fact.path IN ('device.model.family','device.model.identifier','device.operating-system.family','device.operating-system.version')`, enrolmentID)
	if err != nil {
		return err
	}
	applied := map[string]modelTargetAxis{}
	for rows.Next() {
		var path string
		var value []byte
		if err := rows.Scan(&path, &value); err != nil {
			rows.Close()
			return err
		}
		applied[path] = decodeModelTargetAxis(path, value)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	// A current error, deletion or full withdrawal is not absence, even if the
	// raw store intentionally retained a simultaneous value or has no row.
	for path, axis := range current {
		applied[path] = axis
	}
	for _, path := range modelTargetErrorPaths {
		applied[path] = modelTargetAxis{present: true}
	}

	params := mdmdb.RecordMDMDDMModelTargetParams{DeviceChannelID: target.DeviceChannelID, ModelIdentifier: physical.ModelIdentifier, UpdatedAt: now}
	p, family, pairKnown := platform.ClassifyModelFamily(physical.ModelFamily.String)
	pairKnown = pairKnown && physical.Platform.Valid && physical.Platform.String == p
	osName := platform.OperatingSystem(p)
	if physical.ModelIdentifier.Valid && physical.ModelIdentifier.String != "" {
		ip, f, _, ok := platform.ClassifyProduct(physical.ModelIdentifier.String, "")
		pairKnown = pairKnown && ok && ip == p && f == family
	}
	pairKnown = pairKnown && (!physical.OperatingSystem.Valid || physical.OperatingSystem.String == "" || physical.OperatingSystem.String == osName)
	if pairKnown {
		params.Platform, params.ModelFamily = physical.Platform, physical.ModelFamily
		if physical.OsVersion.Valid && len(physical.OsVersion.String) <= 128 && modelTargetVersion.MatchString(physical.OsVersion.String) {
			params.OsVersion = physical.OsVersion
		}
	}

	fAxis, iAxis, oAxis := applied[modelFamilyPath], applied[modelIdentifierPath], applied[modelOSPath]
	fp, ff, _ := platform.ClassifyModelFamily(fAxis.value)
	ip, iff, identifier, _ := platform.ClassifyProduct(iAxis.value, "")
	identityCompatible := (!fAxis.present || fAxis.usable) && (!iAxis.present || iAxis.usable) && (!oAxis.present || oAxis.usable)
	identityCompatible = identityCompatible && (!fAxis.present || !iAxis.present || fp == ip && ff == iff)
	candidateOS := platform.OperatingSystem(ip)
	if pairKnown {
		identityCompatible = identityCompatible && (!fAxis.present || fp == p && ff == family) && (!iAxis.present || ip == p && iff == family) && (!oAxis.present || osAxisMatches(oAxis.value, osName, family))
	} else {
		identityCompatible = identityCompatible && fAxis.usable && iAxis.usable && (!oAxis.present || osAxisMatches(oAxis.value, candidateOS, iff))
		identityCompatible = identityCompatible && (!physical.OperatingSystem.Valid || physical.OperatingSystem.String == "" || physical.OperatingSystem.String == candidateOS)
	}
	// Complete DDM is confirmation, never extra replacement authority. Retain
	// conflicting physical identifiers so repeated reports cannot launder them.
	identityCompatible = identityCompatible && (!iAxis.present || !physical.ModelIdentifier.Valid || physical.ModelIdentifier.String == "" || physical.ModelIdentifier.String == identifier)
	identityTouched := current[modelFamilyPath].present || current[modelIdentifierPath].present || current[modelOSPath].present
	if identityTouched && !identityCompatible {
		params.Platform, params.ModelFamily, params.OsVersion = pgtype.Text{}, pgtype.Text{}, pgtype.Text{}
	} else if identityCompatible {
		if !pairKnown {
			params.Platform = pgtype.Text{String: ip, Valid: true}
			params.ModelFamily = pgtype.Text{String: iff, Valid: true}
			// Recovery never borrows even a syntactically valid physical version.
			params.OsVersion = pgtype.Text{}
		}
		if iAxis.usable && (!physical.ModelIdentifier.Valid || physical.ModelIdentifier.String == "") {
			params.ModelIdentifier = pgtype.Text{String: identifier, Valid: true}
		}
	}
	if version := current[modelVersionPath]; version.present {
		params.OsVersion = pgtype.Text{}
		if version.usable && identityCompatible && params.Platform.Valid && params.ModelFamily.Valid {
			params.OsVersion = pgtype.Text{String: version.value, Valid: true}
		}
	}
	if err := queries.RecordMDMDDMModelTarget(ctx, params); err != nil {
		return err
	}
	if err := validationtarget.ClearUnboundOSObservation(ctx, tx, target.DeviceChannelID); err != nil {
		return err
	}
	// A historical digest can be reapplied by existing projection semantics,
	// but only a newly accepted report owns a new observation clock.
	if newReport && current[modelVersionPath].present && params.OsVersion.Valid {
		return validationtarget.RecordOSObservation(ctx, tx, target.DeviceChannelID, params.OsVersion.String, uuid.UUID(generation.Bytes), "ddm_status", uuid.UUID(reportID.Bytes), now.Time)
	}
	return nil
}

// Error disposition follows application order, independently of raw report
// insertion time and independently of typed status ingestion.
func resolveModelTargetErrors(previous []string, projection StatusProjection) []string {
	unavailable := map[string]bool{}
	if !projection.FullReport {
		for _, path := range previous {
			unavailable[path] = true
		}
	}
	for _, item := range projection.Items {
		if targetModelPath(item.Name) {
			delete(unavailable, item.Name)
		}
	}
	for _, fact := range projection.Facts {
		if targetModelPath(fact.Path) {
			delete(unavailable, fact.Path)
		}
	}
	for _, path := range projection.DeletedPaths {
		if targetModelPath(path) {
			delete(unavailable, path)
		}
	}
	for _, path := range projection.modelTargetErrors {
		unavailable[path] = true
	}
	resolved := []string{}
	for path := range unavailable {
		resolved = append(resolved, path)
	}
	return uniqueSorted(resolved)
}

func targetModelPath(path string) bool {
	switch path {
	case modelFamilyPath, modelIdentifierPath, modelOSPath, modelVersionPath:
		return true
	default:
		return false
	}
}
