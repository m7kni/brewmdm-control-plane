package httpapi

import (
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// addFleetSoftwareSpecs declares the package and App Store assignment specs.
func addFleetSoftwareSpecs(specs map[string]any, key, digest, text map[string]any) {
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		panic(err)
	}
	days := map[string]any{"type": "integer", "minimum": 0, "maximum": limits.UpdateTimingDays, "default": 0}
	packages := closedOpenAPIObject([]string{"groupKey", "installerIdentifier", "versionPolicy"}, map[string]any{
		"groupKey": key, "installerIdentifier": text, "contentDigest": digest,
		"versionPolicy":    map[string]any{"type": "string", "enum": []string{pkgcatalogue.PolicyFixed, pkgcatalogue.PolicyFollowApproved}},
		"mode":             map[string]any{"type": "string", "enum": []string{pkgcatalogue.ModeRequired, pkgcatalogue.ModeUpdateOnly}, "default": pkgcatalogue.ModeRequired},
		"releaseDelayDays": days, "deadlineDays": days, "minimumOsVersion": text, "prerequisiteInstallerIdentifier": text,
	})
	packages["description"] = "Assigns one package catalogue item to a group. fixed needs contentDigest, the SHA-256 of the approved package; follow-approved refuses it. The package file is never read from Git. A complete export leaves these out."
	specs["PackageAssignment"] = packages
	apps := closedOpenAPIObject([]string{"groupKey", "adamId", "pricingParam"}, map[string]any{
		"groupKey": key, "adamId": map[string]any{"type": "string", "pattern": "^[1-9][0-9]*$"}, "pricingParam": text,
		"installMode":      map[string]any{"type": "string", "enum": []string{"required", "optional"}, "default": "required"},
		"removeOnUnassign": map[string]any{"type": "boolean", "default": false}, "removeOnUnenrol": map[string]any{"type": "boolean", "default": false},
	})
	apps["description"] = "Assigns one Apps and Books app to a group. Licence allocation, app configuration, credentials and the automatic update choice stay on the installation. A complete export leaves these out."
	specs["AppStoreAssignment"] = apps
}

func fleetAssignmentEffects(key map[string]any, files int) map[string]any {
	count := func(description string) map[string]any {
		return map[string]any{"type": []string{"integer", "null"}, "minimum": 0, "description": description}
	}
	return map[string]any{"type": "array", "minItems": 1, "maxItems": files,
		"description": "Reach of each package and App Store assignment this plan changes. Not part of the plan. Reading it asks Apple for nothing and changes no licence.",
		"items": closedOpenAPIObject([]string{"kind", "key", "devices", "licencesShort"}, map[string]any{
			"kind": map[string]any{"type": "string", "enum": []string{"PackageAssignment", "AppStoreAssignment"}}, "key": key,
			"devices":       count("Enrolled devices in the group on a platform the item supports. null for a group this plan creates."),
			"licencesShort": count("Licences the app still lacks once the whole plan is applied. null for a package, a withdrawal or an unknown count."),
		})}
}
