package advisory

import (
	"encoding/json"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
)

type nvdConfiguration struct {
	Operator string `json:"operator"`
	Negate   bool   `json:"negate"`
	Nodes    []struct {
		Operator string     `json:"operator"`
		Negate   bool       `json:"negate"`
		Matches  []nvdMatch `json:"cpeMatch"`
	} `json:"nodes"`
}

type nvdMatch struct {
	Vulnerable     bool   `json:"vulnerable"`
	Criteria       string `json:"criteria"`
	StartIncluding string `json:"versionStartIncluding,omitempty"`
	StartExcluding string `json:"versionStartExcluding,omitempty"`
	EndIncluding   string `json:"versionEndIncluding,omitempty"`
	EndExcluding   string `json:"versionEndExcluding,omitempty"`
}

// The CPE search returns candidates. A positive standalone product match
// can establish an app finding; a conjunction with an OS or hardware must
// not be flattened into that finding, nor treated as a clean assessment.
func nvdAppApplicability(identity PackageIdentity, configurations []nvdConfiguration) (affected, fixed string, incomplete bool) {
	var matched []nvdMatch
	var sawProduct bool
	for _, configuration := range configurations {
		independent := !configuration.Negate && (configuration.Operator == "OR" || (configuration.Operator == "" || configuration.Operator == "AND") && len(configuration.Nodes) == 1)
		for _, node := range configuration.Nodes {
			standalone := independent && !node.Negate && (node.Operator == "OR" || node.Operator == "AND" && len(node.Matches) == 1)
			for _, match := range node.Matches {
				if !match.Vulnerable || !strings.HasPrefix(match.Criteria, identity.Name+":") {
					continue
				}
				sawProduct = true
				applies, known := match.appliesToApp(identity)
				if !known || applies && !standalone {
					incomplete = true
				}
				if applies && standalone {
					matched = append(matched, match)
				}
			}
		}
	}
	if len(matched) == 0 {
		return "", "", incomplete || !sawProduct
	}
	// Only a single applicable interval supplies an unambiguous first
	// excluded version. An inclusive end or a compound range does not.
	if !incomplete && len(configurations) == 1 && len(configurations[0].Nodes) == 1 && len(configurations[0].Nodes[0].Matches) == 1 {
		fixed = matched[0].EndExcluding
	}
	encoded, err := json.Marshal(matched)
	if err != nil {
		return "", "", true
	}
	return string(encoded), fixed, incomplete
}

func (match nvdMatch) appliesToApp(identity PackageIdentity) (applies, known bool) {
	components := strings.Split(strings.TrimPrefix(match.Criteria, identity.Name+":"), ":")
	if len(components) != 8 || strings.Join(components[1:5], ":") != "*:*:*:*" || components[6] != "*" || components[7] != "*" ||
		(components[5] != "*" && components[5] != "macos" && components[5] != "mac_os_x") {
		return false, false
	}
	version := components[0]
	hasBounds := match.StartIncluding != "" || match.StartExcluding != "" || match.EndIncluding != "" || match.EndExcluding != ""
	if version != "*" {
		if hasBounds || !appRelease.MatchString(version) {
			return false, false
		}
		return version == identity.Version, true
	}
	if match.StartIncluding != "" && match.StartExcluding != "" || match.EndIncluding != "" && match.EndExcluding != "" {
		return false, false
	}
	for _, bound := range []struct {
		version string
		accept  func(int) bool
	}{
		{match.StartIncluding, func(order int) bool { return order >= 0 }},
		{match.StartExcluding, func(order int) bool { return order > 0 }},
		{match.EndIncluding, func(order int) bool { return order <= 0 }},
		{match.EndExcluding, func(order int) bool { return order < 0 }},
	} {
		if bound.version == "" {
			continue
		}
		order, ok := patchcompliance.CompareNumericVersions(identity.Version, bound.version)
		if !ok || !appRelease.MatchString(bound.version) || (order == 0 && identity.Version != bound.version) {
			return false, false
		}
		if !bound.accept(order) {
			return false, true
		}
	}
	return true, true
}
