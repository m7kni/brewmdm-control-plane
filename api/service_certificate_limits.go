package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
)

//go:embed service-certificate-limits.v1.json
var serviceCertificateLimitsJSON []byte

// ServiceCertificateLimits bounds the Owner external SCEP CA configuration,
// its delivery and its renewal. They are the only source of these numbers.
type ServiceCertificateLimits struct {
	RequestBytes             uint64 `json:"requestBytes"`
	Configurations           uint64 `json:"configurations"`
	SlugBytes                uint64 `json:"slugBytes"`
	DisplayNameBytes         uint64 `json:"displayNameBytes"`
	CAURLBytes               uint64 `json:"caUrlBytes"`
	ChallengeBytes           uint64 `json:"challengeBytes"`
	SubjectAttributes        uint64 `json:"subjectAttributes"`
	SubjectAltNames          uint64 `json:"subjectAltNames"`
	TemplateBytes            uint64 `json:"templateBytes"`
	ValidityDaysMaximum      uint64 `json:"validityDaysMaximum"`
	RenewalWindowDaysMinimum uint64 `json:"renewalWindowDaysMinimum"`
	RenewalWindowDaysMaximum uint64 `json:"renewalWindowDaysMaximum"`
	SSIDBytes                uint64 `json:"ssidBytes"`
	VPNFieldBytes            uint64 `json:"vpnFieldBytes"`
	// TrustAnchors bounds the trusted root certificates one configuration
	// delivers; TrustAnchorBytes bounds each certificate's DER encoding.
	TrustAnchors           uint64 `json:"trustAnchors"`
	TrustAnchorBytes       uint64 `json:"trustAnchorBytes"`
	TrustedServerNames     uint64 `json:"trustedServerNames"`
	TrustedServerNameBytes uint64 `json:"trustedServerNameBytes"`
	// SettingsBytes bounds the stored settings document of one revision.
	SettingsBytes uint64 `json:"settingsBytes"`
	// ACMERSAKeySizeMinimum and ACMERSAKeySizeMaximum bound an ACME RSA key,
	// which must also be a multiple of 8 (Apple's ACMECertificate rule).
	ACMERSAKeySizeMinimum uint64 `json:"acmeRsaKeySizeMinimum"`
	ACMERSAKeySizeMaximum uint64 `json:"acmeRsaKeySizeMaximum"`
	// ExtendedKeyUsages bounds the requested extended key usage OIDs of an
	// ACME identity; ExtendedKeyUsageBytes bounds each dotted OID.
	ExtendedKeyUsages     uint64 `json:"extendedKeyUsages"`
	ExtendedKeyUsageBytes uint64 `json:"extendedKeyUsageBytes"`
	// RenewalMinimumAgeSeconds is the least time after a generation's install
	// before it is renewed, whatever its certificate's lifetime.
	RenewalMinimumAgeSeconds uint64 `json:"renewalMinimumAgeSeconds"`
	// RenewalWindowLifetimePercent caps the renewal window at this share of
	// the lifetime the device reported for the certificate, so a certificate
	// issued for less than the window is renewed once per lifetime.
	RenewalWindowLifetimePercent uint64 `json:"renewalWindowLifetimePercent"`
	// IssuanceSlackSeconds is how far a reported certificate's not-before may
	// lie from the install acknowledgement and still be the certificate that
	// install issued (CA backdating and clock skew).
	IssuanceSlackSeconds uint64 `json:"issuanceSlackSeconds"`
	RenewalRetrySeconds  uint64 `json:"renewalRetrySeconds"`
	RenewalBatchItems    uint64 `json:"renewalBatchItems"`
	// ServiceCAKeyBits is the RSA size of the built-in service CA's issuing
	// key (#2948); SCEP envelopes need an RSA issuing key.
	ServiceCAKeyBits uint64 `json:"serviceCaKeyBits"`
	// ServiceCALeafRSAKeyBitsMinimum is the smallest RSA device key the
	// built-in CA signs.
	ServiceCALeafRSAKeyBitsMinimum uint64 `json:"serviceCaLeafRsaKeyBitsMinimum"`
	// ServiceCACertificateBytes bounds the DER of each certificate an Owner
	// uploads to activate the issuing CA (the issuing CA and its root).
	ServiceCACertificateBytes uint64 `json:"serviceCaCertificateBytes"`
	// ServiceCABackdateSeconds moves a leaf's not-before into the past to
	// absorb device clock skew.
	ServiceCABackdateSeconds uint64 `json:"serviceCaBackdateSeconds"`
	// ServiceCACRLValiditySeconds is how long a published CRL stays valid;
	// ServiceCACRLRefreshSeconds is when a fresh one is signed even without a
	// new revocation.
	ServiceCACRLValiditySeconds uint64 `json:"serviceCaCrlValiditySeconds"`
	ServiceCACRLRefreshSeconds  uint64 `json:"serviceCaCrlRefreshSeconds"`
	// ServiceCATokenBytes is the random length of one issuance token: the
	// one-time SCEP challenge the built-in CA checks.
	ServiceCATokenBytes uint64 `json:"serviceCaTokenBytes"`
	CommandTTLSeconds   uint64 `json:"commandTtlSeconds"`
}

func ServiceCertificateLimitsV1() (ServiceCertificateLimits, error) {
	return parseServiceCertificateLimits(serviceCertificateLimitsJSON)
}

func parseServiceCertificateLimits(raw []byte) (ServiceCertificateLimits, error) {
	invalid := errors.New("invalid service certificate limits")
	var out ServiceCertificateLimits
	fields := map[string]*uint64{
		"requestBytes": &out.RequestBytes, "configurations": &out.Configurations, "slugBytes": &out.SlugBytes,
		"displayNameBytes": &out.DisplayNameBytes, "caUrlBytes": &out.CAURLBytes, "challengeBytes": &out.ChallengeBytes,
		"subjectAttributes": &out.SubjectAttributes, "subjectAltNames": &out.SubjectAltNames, "templateBytes": &out.TemplateBytes,
		"validityDaysMaximum": &out.ValidityDaysMaximum, "renewalWindowDaysMinimum": &out.RenewalWindowDaysMinimum,
		"renewalWindowDaysMaximum": &out.RenewalWindowDaysMaximum, "ssidBytes": &out.SSIDBytes, "vpnFieldBytes": &out.VPNFieldBytes,
		"trustAnchors": &out.TrustAnchors, "trustAnchorBytes": &out.TrustAnchorBytes, "trustedServerNames": &out.TrustedServerNames,
		"trustedServerNameBytes": &out.TrustedServerNameBytes, "settingsBytes": &out.SettingsBytes,
		"acmeRsaKeySizeMinimum": &out.ACMERSAKeySizeMinimum, "acmeRsaKeySizeMaximum": &out.ACMERSAKeySizeMaximum,
		"extendedKeyUsages": &out.ExtendedKeyUsages, "extendedKeyUsageBytes": &out.ExtendedKeyUsageBytes,
		"renewalMinimumAgeSeconds": &out.RenewalMinimumAgeSeconds, "renewalWindowLifetimePercent": &out.RenewalWindowLifetimePercent,
		"issuanceSlackSeconds": &out.IssuanceSlackSeconds,
		"renewalRetrySeconds":  &out.RenewalRetrySeconds, "renewalBatchItems": &out.RenewalBatchItems, "commandTtlSeconds": &out.CommandTTLSeconds,
		"serviceCaKeyBits": &out.ServiceCAKeyBits, "serviceCaLeafRsaKeyBitsMinimum": &out.ServiceCALeafRSAKeyBitsMinimum,
		"serviceCaCertificateBytes": &out.ServiceCACertificateBytes, "serviceCaBackdateSeconds": &out.ServiceCABackdateSeconds,
		"serviceCaCrlValiditySeconds": &out.ServiceCACRLValiditySeconds, "serviceCaCrlRefreshSeconds": &out.ServiceCACRLRefreshSeconds,
		"serviceCaTokenBytes": &out.ServiceCATokenBytes,
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return ServiceCertificateLimits{}, invalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return ServiceCertificateLimits{}, invalid
		}
		seen[key] = true
		var number uint64
		if decoder.Decode(&number) != nil {
			return ServiceCertificateLimits{}, invalid
		}
		if key == "formatVersion" {
			if number != 1 {
				return ServiceCertificateLimits{}, invalid
			}
			continue
		}
		field, ok := fields[key]
		if !ok || number == 0 || number >= math.MaxInt32 {
			return ServiceCertificateLimits{}, invalid
		}
		*field = number
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seen["formatVersion"] || len(seen) != len(fields)+1 {
		return ServiceCertificateLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ServiceCertificateLimits{}, invalid
	}
	if out.RenewalWindowLifetimePercent >= 100 || out.ACMERSAKeySizeMinimum > out.ACMERSAKeySizeMaximum || out.ACMERSAKeySizeMinimum%8 != 0 || out.ACMERSAKeySizeMaximum%8 != 0 ||
		out.RenewalWindowDaysMinimum > out.RenewalWindowDaysMaximum || out.RenewalWindowDaysMaximum >= out.ValidityDaysMaximum || out.ChallengeBytes >= out.RequestBytes ||
		out.RequestBytes > out.SettingsBytes || out.TrustAnchors*base64Length(out.TrustAnchorBytes) >= out.RequestBytes {
		return ServiceCertificateLimits{}, invalid
	}
	// The built-in CA: RSA sizes are whole bytes, a CRL is re-signed before it
	// lapses, both uploaded certificates fit one request as PEM (base64 plus
	// line breaks and armour), and a token carries at least 128 random bits.
	if out.ServiceCAKeyBits%8 != 0 || out.ServiceCALeafRSAKeyBitsMinimum%8 != 0 || out.ServiceCACRLRefreshSeconds >= out.ServiceCACRLValiditySeconds ||
		2*(base64Length(out.ServiceCACertificateBytes)*65/64+64) >= out.RequestBytes || out.ServiceCATokenBytes < 16 || out.ServiceCATokenBytes > out.ChallengeBytes {
		return ServiceCertificateLimits{}, invalid
	}
	return out, nil
}

// base64Length is the standard padded base64 length of n bytes: a trust
// anchor travels base64-encoded in the request and in the stored settings.
func base64Length(n uint64) uint64 { return (n + 2) / 3 * 4 }
