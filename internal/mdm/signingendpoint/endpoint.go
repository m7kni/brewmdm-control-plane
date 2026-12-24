// Package signingendpoint defines the destination contract shared by Settings
// and the push certificate signing client.
package signingendpoint

import "net/url"

// Default is the vendor service used when no override is saved.
const Default = "https://signing.brewmdm.app/sign"

// Valid accepts an exact, credential-free HTTPS /sign URL. Settings and the
// sender share this rule so they cannot disagree about a saved value.
func Valid(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil &&
		parsed.EscapedPath() == "/sign" && !parsed.ForceQuery && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.String() == endpoint
}
