package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
)

//go:embed organisation-limits.v1.json
var organisationLimitsJSON []byte

// OrganisationLimits bound the organisation name and employee support contact
// an administrator may save, in characters. organisation-limits.v1.json is
// their only source. The support email and phone bounds are what an Automated
// Device Enrolment profile carries, so a saved value always fits one.
type OrganisationLimits struct {
	DisplayNameMaximumCharacters  int
	HelpDeskNameMaximumCharacters int
	SupportEmailMaximumCharacters int
	SupportPhoneMaximumCharacters int
	SupportLinkMaximumCharacters  int
	HelpTextMaximumCharacters     int
	PrivacyLinkMaximumCharacters  int
}

// OrganisationLimitsV1 reads the embedded limits strictly.
func OrganisationLimitsV1() (OrganisationLimits, error) {
	return parseOrganisationLimits(organisationLimitsJSON)
}

func parseOrganisationLimits(raw []byte) (OrganisationLimits, error) {
	invalid := errors.New("invalid organisation limits")
	if duplicateJSONKeys(raw) {
		return OrganisationLimits{}, invalid
	}
	var document struct {
		FormatVersion                 int `json:"formatVersion"`
		DisplayNameMaximumCharacters  int `json:"displayNameMaximumCharacters"`
		HelpDeskNameMaximumCharacters int `json:"helpDeskNameMaximumCharacters"`
		SupportEmailMaximumCharacters int `json:"supportEmailMaximumCharacters"`
		SupportPhoneMaximumCharacters int `json:"supportPhoneMaximumCharacters"`
		SupportLinkMaximumCharacters  int `json:"supportLinkMaximumCharacters"`
		HelpTextMaximumCharacters     int `json:"helpTextMaximumCharacters"`
		PrivacyLinkMaximumCharacters  int `json:"privacyPolicyLinkMaximumCharacters"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || decoder.Decode(&struct{}{}) != io.EOF || document.FormatVersion != 1 {
		return OrganisationLimits{}, invalid
	}
	for _, bound := range []int{document.DisplayNameMaximumCharacters, document.HelpDeskNameMaximumCharacters, document.SupportEmailMaximumCharacters, document.SupportPhoneMaximumCharacters, document.SupportLinkMaximumCharacters, document.HelpTextMaximumCharacters, document.PrivacyLinkMaximumCharacters} {
		if bound < 1 {
			return OrganisationLimits{}, invalid
		}
	}
	return OrganisationLimits{
		DisplayNameMaximumCharacters:  document.DisplayNameMaximumCharacters,
		HelpDeskNameMaximumCharacters: document.HelpDeskNameMaximumCharacters,
		SupportEmailMaximumCharacters: document.SupportEmailMaximumCharacters,
		SupportPhoneMaximumCharacters: document.SupportPhoneMaximumCharacters,
		SupportLinkMaximumCharacters:  document.SupportLinkMaximumCharacters,
		HelpTextMaximumCharacters:     document.HelpTextMaximumCharacters,
		PrivacyLinkMaximumCharacters:  document.PrivacyLinkMaximumCharacters,
	}, nil
}
