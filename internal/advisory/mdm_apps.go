package advisory

import (
	"context"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

const mdmAppKind = "mdm-app"

var appRelease = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$`)

// Match exact observed bundle IDs to reviewed desktop products. These
// identifiers describe inventory, not code-signing identity. Mobile apps,
// conflicting observations and other release schemes do not inherit a match.
func mapMDMApp(bundle, version, platform string, unambiguous bool) Mapping {
	if platform != "macos" || !unambiguous || !appRelease.MatchString(version) {
		return Mapping{Status: MappingUnmapped}
	}
	var product string
	switch bundle {
	case "org.mozilla.firefox":
		product = "mozilla:firefox"
	case "org.videolan.vlc":
		product = "videolan:vlc_media_player"
	default:
		return Mapping{Status: MappingUnmapped}
	}
	return Mapping{
		Status:     MappingMapped,
		Identity:   PackageIdentity{Ecosystem: "CPE", Name: "cpe:2.3:a:" + product, Version: version, Target: "macos"},
		Confidence: ConfidenceCurated, Provenance: "mdm-macos-bundle-to-nvd-cpe:" + bundle, CatalogueVersion: "mdm-apps-v1",
	}
}

// AppAssessmentPage holds device-level detail for the latest refresh. This
// is omitted for actors who cannot read the fleet.
type AppAssessmentPage struct {
	Items     []AppAssessment `json:"items"`
	Truncated bool            `json:"truncated"`
}

// AppAssessment describes an installed bundle as observed by MDM, without
// exposing its raw device channel identifier or sending it to the provider.
type AppAssessment struct {
	EnrolmentID      string    `json:"enrolmentId"`
	Identity         string    `json:"identity"`
	Platform         string    `json:"platform"`
	State            string    `json:"state"`
	InstalledVersion *string   `json:"installedVersion"`
	AdvisoryID       *string   `json:"advisoryId"`
	FixedVersion     *string   `json:"fixedVersion"`
	Severity         *string   `json:"severity"`
	ObservedAt       time.Time `json:"observedAt"`
}

func readAppAssessments(ctx context.Context, tx pgx.Tx, refreshID uuid.UUID, limit int64, scope advisoryScope) (*AppAssessmentPage, error) {
	scopeCTE := ""
	scopeFilter := ""
	args := []any{refreshID, limit}
	if scope.restricted {
		scopeCTE, args = scope.cte("WITH", args)
		scopeFilter = ` AND ` + devicescope.EnrolmentIDPredicate("a.device_id")
	}
	rows, err := tx.Query(ctx, scopeCTE+`SELECT a.device_id::text,i.bundle,i.platform,a.assessment_state,
		NULLIF(i.version,''),f.advisory_id,f.fixed_version,f.severity,i.observed_at
		FROM advisory_package_assessments a
		JOIN advisory_current_mdm_apps i ON (i.enrolment_id,i.command_id,i.bundle_key,i.version_key)=(a.device_id,a.observation_id,a.token,a.installed_version)
		LEFT JOIN advisory_findings f USING(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version)
		WHERE a.refresh_id=$1 AND a.kind='mdm-app'`+scopeFilter+`
		ORDER BY CASE WHEN f.advisory_id IS NOT NULL THEN 0 WHEN a.assessment_state='zero-findings' THEN 2 ELSE 1 END,
		 CASE WHEN upper(f.severity)='CRITICAL' THEN 0 ELSE 1 END, a.token,a.device_id,a.installed_version,f.advisory_id LIMIT $2`, args...)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	page := AppAssessmentPage{Items: []AppAssessment{}}
	for rows.Next() {
		if int64(len(page.Items)) == limit-1 {
			page.Truncated = true
			break
		}
		var item AppAssessment
		if err := rows.Scan(&item.EnrolmentID, &item.Identity, &item.Platform, &item.State, &item.InstalledVersion, &item.AdvisoryID, &item.FixedVersion, &item.Severity, &item.ObservedAt); err != nil {
			return nil, ErrUnavailable
		}
		page.Items = append(page.Items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return &page, nil
}
