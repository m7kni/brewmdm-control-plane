package adminapi

import (
	"strings"
	"testing"
)

func TestOrganisationLimitsAreReadStrictly(t *testing.T) {
	t.Parallel()
	limits, err := OrganisationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// Apple bounds an ADE profile's support email and phone; a saved contact
	// must always fit (internal/mdm/adesync).
	if limits.SupportEmailMaximumCharacters > 250 || limits.SupportPhoneMaximumCharacters > 50 {
		t.Fatalf("a support contact may not fit an ADE profile: %+v", limits)
	}
	source := string(organisationLimitsJSON)
	for name, raw := range map[string]string{
		"missing bound":  strings.Replace(source, "\"supportLinkMaximumCharacters\": 500", "\"supportLinkMaximumCharacters\": 0", 1),
		"unknown member": strings.Replace(source, "{", "{\"unknown\": 1,", 1),
		"duplicate":      strings.Replace(source, "{", "{\"formatVersion\": 1,", 1),
		"version":        strings.Replace(source, "\"formatVersion\": 1", "\"formatVersion\": 2", 1),
		"trailing":       source + "{}",
	} {
		if raw == source {
			t.Fatalf("%s: the fixture did not change", name)
		}
		if _, err := parseOrganisationLimits([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
