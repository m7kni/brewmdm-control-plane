package adminapi

import (
	"bytes"
	"testing"
)

func TestServiceCertificateLimitsStrictReader(t *testing.T) {
	limits, err := ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.RenewalWindowDaysMinimum < 1 || limits.ChallengeBytes == 0 {
		t.Fatalf("limits = %+v", limits)
	}
	for _, raw := range [][]byte{
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 2`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"ssidBytes"`), []byte(`"unknown"`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"ssidBytes": 32`), []byte(`"ssidBytes": 0`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"ssidBytes": 32`), []byte(`"ssidBytes": null`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"ssidBytes": 32`), []byte(`"ssidBytes": 1.5`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 1,"formatVersion": 1`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"renewalWindowDaysMinimum": 1`), []byte(`"renewalWindowDaysMinimum": 999`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"challengeBytes": 1024`), []byte(`"challengeBytes": 99999`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`  "commandTtlSeconds": 604800`+"\n"), nil, 1),
		// Every trust anchor at its bound must fit inside one request.
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"trustAnchorBytes": 4096`), []byte(`"trustAnchorBytes": 9300`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"settingsBytes": 65536`), []byte(`"settingsBytes": 4096`), 1),
		// #1599: ACME RSA key bounds are ordered multiples of 8.
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"acmeRsaKeySizeMinimum": 1024`), []byte(`"acmeRsaKeySizeMinimum": 8192`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"acmeRsaKeySizeMaximum": 4096`), []byte(`"acmeRsaKeySizeMaximum": 4095`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`  "extendedKeyUsages": 8,`+"\n"), nil, 1),
		// The renewal window is capped at a share of the observed lifetime.
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"renewalWindowLifetimePercent": 33`), []byte(`"renewalWindowLifetimePercent": 100`), 1),
		// #2948: the built-in CA re-signs its CRL before it lapses, uses whole-byte
		// RSA sizes and fits both uploaded certificates in one request.
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"serviceCaCrlRefreshSeconds": 302400`), []byte(`"serviceCaCrlRefreshSeconds": 604800`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"serviceCaKeyBits": 2048`), []byte(`"serviceCaKeyBits": 2047`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"serviceCaCertificateBytes": 8192`), []byte(`"serviceCaCertificateBytes": 32768`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`"serviceCaTokenBytes": 32`), []byte(`"serviceCaTokenBytes": 8`), 1),
		bytes.Replace(serviceCertificateLimitsJSON, []byte(`  "serviceCaBackdateSeconds": 300,`+"\n"), nil, 1),
		append(append([]byte{}, serviceCertificateLimitsJSON...), []byte(`{}`)...),
	} {
		if _, err := parseServiceCertificateLimits(raw); err == nil {
			t.Fatalf("invalid limits admitted: %s", raw)
		}
	}
}
