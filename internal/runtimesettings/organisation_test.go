package runtimesettings

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// The console checks the same vectors before it sends a value
// (web/src/features/organisation/organisation.test.mjs).
func TestOrganisationSettingsAcceptOnlyUsableContactValues(t *testing.T) {
	raw, err := os.ReadFile("testdata/organisation-values.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	type values struct{ Accepted, Refused []string }
	var vectors struct {
		Name, SupportEmail, SupportPhone, SupportLink values
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		setting Setting[string]
		values  values
	}{
		{OrganisationDisplayName, vectors.Name},
		{OrganisationHelpDeskName, vectors.Name},
		{OrganisationSupportEmail, vectors.SupportEmail},
		{OrganisationSupportPhone, vectors.SupportPhone},
		{OrganisationSupportLink, vectors.SupportLink},
	} {
		if len(tc.values.Accepted) == 0 || len(tc.values.Refused) == 0 {
			t.Fatalf("%s has no vectors", tc.setting.Key())
		}
		for _, value := range append([]string{""}, tc.values.Accepted...) {
			if _, err := tc.setting.Definition().Canonical(mustJSON(value)); err != nil {
				t.Errorf("%s refused %q", tc.setting.Key(), value)
			}
		}
		for _, value := range tc.values.Refused {
			if _, err := tc.setting.Definition().Canonical(mustJSON(value)); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("%s accepted %q", tc.setting.Key(), value)
			}
		}
	}
}

func TestReadOrganisationKeepsWhatIsSetAndDropsAValueNoLongerAccepted(t *testing.T) {
	got, err := ReadOrganisation(context.Background(), Static{
		"organisation.displayName":  "Example Ltd",
		"organisation.supportEmail": "help@example.test",
		"organisation.supportLink":  "http://help.example.test",
	})
	if err != nil || got != (Organisation{DisplayName: "Example Ltd", SupportEmail: "help@example.test"}) {
		t.Fatalf("organisation = %+v, %v", got, err)
	}
	if got, err := ReadOrganisation(context.Background(), failingSource{}); !errors.Is(err, ErrUnavailable) || got != (Organisation{}) {
		t.Fatalf("an unanswered source = %+v, %v", got, err)
	}
}
