package email

import (
	"testing"

	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

func TestConnectionConfigKeepsTransportConstraints(t *testing.T) {
	t.Parallel()
	base := ConnectionInput{Transport: TransportCloudflareAPI, FromAddress: "sender@example.test", AccountID: "0123456789abcdef", Credential: "fixture-credential"} // #nosec G101 -- synthetic input for validation.
	for _, test := range []struct {
		name   string
		change func(*ConnectionInput)
	}{
		{"missing sender", func(in *ConnectionInput) { in.FromAddress = "" }},
		{"malformed sender", func(in *ConnectionInput) { in.FromAddress = "invalid" }},
		{"header injection", func(in *ConnectionInput) { in.FromName = "invalid\n" }},
		{"invalid account", func(in *ConnectionInput) { in.AccountID = "not-hex" }},
		{"missing credential", func(in *ConnectionInput) { in.Credential = "" }},
		{"embedded line break", func(in *ConnectionInput) { in.Credential = "invalid\n" }},
		{"unknown transport", func(in *ConnectionInput) { in.Transport = "other" }},
		{"API account on SMTP", func(in *ConnectionInput) { in.Transport = TransportSMTP }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := base
			test.change(&input)
			if _, err := input.Config(); err == nil {
				t.Fatal("accepted invalid outbound connection")
			}
		})
	}
	cfg, err := base.Config()
	if err != nil || cfg.Transport != TransportCloudflareAPI || !cfg.Enabled {
		t.Fatal("valid API settings were refused")
	}
	base.Transport, base.AccountID = TransportSMTP, ""
	cfg, err = base.Config()
	if err != nil || cfg.Transport != TransportSMTP || cfg.smtpPort != emaillimits.EmailV1SmtpImplicitTlsPort || cfg.smtpUsername != "api_token" {
		t.Fatal("SMTP did not retain the fixed implicit TLS relay contract")
	}
}
