package baseline

import (
	"sync"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
)

// customPreferenceValidator is built once from the embedded limits. A failure
// to load them leaves it nil, and every custom-preference row is refused.
var customPreferenceValidator = sync.OnceValues(custompref.New)

// checkCustomPreference validates one custom-preference row's bound domain and
// JSON dictionary with the bounded custom-preference validator. It returns a
// closed reason and a placeholder name; it never returns a bound value or the
// validator's error text. A missing or duplicated binding is already refused by
// the placeholder check, so it is skipped here.
func checkCustomPreference(row Row, b Binding) (reason, detail string) {
	domain, domainCount := b.value(row.Key, "<third-party-domain>")
	raw, rawCount := b.value(row.Key, "<tenant-value>")
	if domainCount != 1 || rawCount != 1 || domain == "" || raw == "" {
		return "", ""
	}
	validator, err := customPreferenceValidator()
	if err != nil {
		return "custom-preference-validator-unavailable", ""
	}
	if validator.ValidateDomain(domain) != nil {
		return "custom-preference-domain-invalid", "<third-party-domain>"
	}
	if _, err := validator.ParseJSON([]byte(raw)); err != nil {
		return "custom-preference-values-invalid", "<tenant-value>"
	}
	return "", ""
}
