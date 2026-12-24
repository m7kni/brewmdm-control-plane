// Package pssopolicy defines the shared input contract for Platform SSO in Setup Assistant.
package pssopolicy

import (
	_ "embed"
	"encoding/json"
	"net/url"
)

//go:embed platform-sso-limits.v1.json
var limitsJSON []byte

// Limits are the embedded Setup Assistant policy and exchange bounds.
type Limits struct {
	ChallengeSeconds int `json:"challengeSeconds"`
	SecretBytes      int `json:"secretBytes"`
	URLBytes         int `json:"urlBytes"`
	PinCertificates  int `json:"pinCertificates"`
	Profiles         int `json:"profiles"`
	IdentifierBytes  int `json:"identifierBytes"`
}

var limits = func() Limits {
	var l Limits
	if json.Unmarshal(limitsJSON, &l) != nil || l.ChallengeSeconds <= 0 || l.SecretBytes <= 0 || l.URLBytes <= 0 ||
		l.PinCertificates <= 0 || l.Profiles <= 0 || l.IdentifierBytes <= 0 {
		panic("invalid embedded Platform SSO limits")
	}
	return l
}()

// LimitsV1 returns the bounds used by Settings and device enrolment.
func LimitsV1() Limits { return limits }

// ValidIdentifier accepts the opaque printable values used by ADE assignments.
func ValidIdentifier(value string) bool {
	if len(value) == 0 || len(value) > limits.IdentifierBytes {
		return false
	}
	for i := range len(value) {
		if value[i] < '!' || value[i] > '~' {
			return false
		}
	}
	return true
}

// ValidArtifactURL accepts a canonical HTTPS URL with no credential fields.
// Setup Assistant fetches these public artefacts before it has enrolled.
func ValidArtifactURL(value string) bool {
	if len(value) == 0 || len(value) > limits.URLBytes {
		return false
	}
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.Opaque == "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.String() == value
}
