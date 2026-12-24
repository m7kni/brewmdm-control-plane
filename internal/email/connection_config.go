package email

import (
	"strings"

	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

// ConnectionInput replaces the entire outbound connection. Credential is write-only.
type ConnectionInput struct {
	Transport   string `json:"transport"`
	FromAddress string `json:"fromAddress"`
	FromName    string `json:"fromName"`
	AccountID   string `json:"accountId"`
	Credential  string `json:"credential"`
}

// Config validates the hosted API or its fixed implicit-TLS relay. The Settings
// writer does not allow a browser to direct SMTP connections to arbitrary hosts.
func (in ConnectionInput) Config() (Config, error) {
	if !validAddress(in.FromAddress) || !validDisplayName(in.FromName) || in.Credential == "" || strings.ContainsAny(in.Credential, "\r\n\x00") {
		return Config{}, ErrUnavailable
	}
	cfg := Config{Enabled: true, Transport: in.Transport, From: Address{Address: in.FromAddress, Name: in.FromName}}
	switch in.Transport {
	case TransportCloudflareAPI:
		if !validAccountID(in.AccountID) {
			return Config{}, ErrUnavailable
		}
		cfg.cloudflareAccountID, cfg.cloudflareAPIToken = in.AccountID, newSecret(in.Credential)
	case TransportSMTP:
		if in.AccountID != "" {
			return Config{}, ErrUnavailable
		}
		cfg.smtpHost, cfg.smtpPort, cfg.smtpUsername, cfg.smtpPassword = "smtp.mx.cloudflare.net", emaillimits.EmailV1SmtpImplicitTlsPort, "api_token", newSecret(in.Credential)
	default:
		return Config{}, ErrUnavailable
	}
	return cfg, nil
}
