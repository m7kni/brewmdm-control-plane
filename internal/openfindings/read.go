// Package openfindings shares the current Homebrew finding projection between
// the vulnerability reads, the device drill-through and materialised exports.
package openfindings

// prior_candidates excludes positives in the newest refresh. They can
// supply their own episode only when transition retention is unprotected.
const changes = `WITH latest AS (
	SELECT id,transition_retention_protected FROM advisory_refreshes ORDER BY completed_at DESC, id DESC LIMIT 1
), latest_available AS (
	SELECT id,transition_retention_protected FROM advisory_refreshes WHERE provider_state='available'
	ORDER BY completed_at DESC, id DESC LIMIT 1
), last_change AS (
	SELECT DISTINCT ON (device_id,kind,tap_key,token,advisory_id)
		device_id,kind,tap_key,token,advisory_id,refresh_id,transition_kind,installed_versions,severity
	FROM advisory_finding_transitions WHERE kind IN ('formula','cask')
	ORDER BY device_id,kind,tap_key,token,advisory_id,transition_sequence DESC
), prior_candidates AS (
	SELECT device_id,kind,tap_key,token,advisory_id,refresh_id,installed_versions,severity
	FROM last_change WHERE transition_kind='detected'
	UNION ALL
	SELECT f.device_id,f.kind,f.tap_key,f.token,f.advisory_id,f.refresh_id,NULL,NULL
	FROM advisory_findings f
	WHERE f.kind IN ('formula','cask') AND f.refresh_id=(SELECT id FROM latest_available)
		AND NOT (SELECT transition_retention_protected FROM latest_available)
		AND (SELECT id FROM latest_available)<>(SELECT id FROM latest)
)`

const subjects = `, subjects AS (
	SELECT DISTINCT ON (c.device_id,c.kind,c.tap_key,c.token,c.advisory_id)
		c.*,r.completed_at,r.provider
	FROM candidates c JOIN advisory_refreshes r ON r.id=c.refresh_id
	JOIN managed_endpoints device ON device.id=c.device_id AND device.status='active'
	ORDER BY c.device_id,c.kind,c.tap_key,c.token,c.advisory_id,
		(c.installed_versions IS NOT NULL) DESC,r.completed_at DESC,r.id DESC
)`

// Subjects selects one open episode per active device, package and advisory.
// As in patch compliance, the last available unprotected refresh can supply
// missing legacy detections. A mixed-provider failure can also leave real
// positives in the newest refresh without writing any transitions.
const Subjects = changes + `, candidates AS (
	SELECT * FROM prior_candidates
	UNION ALL
	SELECT f.device_id,f.kind,f.tap_key,f.token,f.advisory_id,f.refresh_id,NULL,NULL
	FROM advisory_findings f JOIN latest r ON r.id=f.refresh_id
	WHERE f.kind IN ('formula','cask') AND NOT r.transition_retention_protected
)` + subjects

// Evidence keeps every version from the last positive refresh in this episode,
// not a union of historical versions. If inventory retention removed the rows,
// only detection versions and their worst grade survive. That grade belongs
// to a specific version only for a single-version detection. Never borrow an
// observation, range, fix or enrichment from another assessment. Mappings are constrained
// to curated; a multi-provider refresh routes formulae to OSV and casks to NVD.
//
// A current positive already has the winning refresh. Look backwards only
// for subjects absent from it. Order by the refresh pair alone so WITH TIES
// keeps all affected versions from a single historical refresh.
const Evidence = changes + `, current_versions AS NOT MATERIALIZED (
	SELECT f.* FROM advisory_findings f
	WHERE f.refresh_id=(SELECT id FROM latest) AND f.kind IN ('formula','cask')
), candidates AS MATERIALIZED (
	SELECT c.* FROM prior_candidates c
	WHERE NOT EXISTS (
		SELECT 1 FROM current_versions f
		WHERE (f.device_id,f.kind,f.tap_key,f.token,f.advisory_id)=(c.device_id,c.kind,c.tap_key,c.token,c.advisory_id)
	)
)` + subjects + `, open_findings AS (
	SELECT f.device_id,f.kind,f.tap_key,f.token,f.advisory_id,f.observation_id,
		f.installed_version,f.severity,f.severity AS package_severity,
		f.affected_range,f.fixed_version,f.epss_score,f.epss_percentile,f.known_exploited,f.exploitation_as_of,
		f.source,f.mapping_confidence,a.assessment_state IS DISTINCT FROM 'findings' AS incomplete
	FROM current_versions f
	JOIN managed_endpoints device ON device.id=f.device_id AND device.status='active'
	LEFT JOIN advisory_package_assessments a USING (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version)
	LEFT JOIN (
		SELECT DISTINCT device_id,kind,tap_key,token,advisory_id FROM prior_candidates
		WHERE (SELECT transition_retention_protected FROM latest)
	) episode USING (device_id,kind,tap_key,token,advisory_id)
	WHERE NOT (SELECT transition_retention_protected FROM latest) OR episode.device_id IS NOT NULL
	UNION ALL
	SELECT s.device_id,s.kind,s.tap_key,s.token,s.advisory_id,f.observation_id,
		COALESCE(f.installed_version,detected.version) AS installed_version,
		COALESCE(f.severity,CASE WHEN jsonb_array_length(s.installed_versions)=1 THEN upper(s.severity) END,'UNRATED') AS severity,
		COALESCE(f.severity,upper(s.severity),'UNRATED') AS package_severity,
		f.affected_range,f.fixed_version,f.epss_score,f.epss_percentile,f.known_exploited,f.exploitation_as_of,
		COALESCE(f.source,CASE WHEN s.provider='nvd' OR (s.provider='multi' AND s.kind='cask')
			THEN 'nvd.nist.gov' ELSE 'osv.dev' END) AS source,
		COALESCE(f.mapping_confidence,'curated') AS mapping_confidence,
		true AS incomplete
	FROM subjects s
	LEFT JOIN LATERAL (
		SELECT finding.* FROM advisory_findings finding
		JOIN advisory_refreshes r ON r.id=finding.refresh_id
		WHERE (finding.device_id,finding.kind,finding.tap_key,finding.token,finding.advisory_id)
			=(s.device_id,s.kind,s.tap_key,s.token,s.advisory_id)
			AND (r.completed_at,r.id)>=(s.completed_at,s.refresh_id)
		ORDER BY r.completed_at DESC,r.id DESC FETCH FIRST ROW WITH TIES
	) f ON true
	LEFT JOIN LATERAL jsonb_array_elements_text(CASE WHEN f.refresh_id IS NULL THEN s.installed_versions END) detected(version) ON true
)`
