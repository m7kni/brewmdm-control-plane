package adminapi

import (
	"bytes"
	"testing"
)

func TestEnrolmentIssuerLimitsStrictReader(t *testing.T) {
	limits, err := EnrolmentIssuerLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.ChainCertificates < 2 || limits.UpstreamTimeoutSeconds == 0 || limits.TokenAttemptIntervalSeconds == 0 {
		t.Fatalf("limits = %+v", limits)
	}
	for _, raw := range [][]byte{
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 2`), 1),
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"urlBytes"`), []byte(`"unknown"`), 1),
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"urlBytes": 2048`), []byte(`"urlBytes": 0`), 1),
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"urlBytes": 2048`), []byte(`"urlBytes": null`), 1),
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"urlBytes": 2048`), []byte(`"urlBytes": 1.5`), 1),
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 1,"formatVersion": 1`), 1),
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`  "failuresBeforeUnavailable": 3`+"\n"), nil, 1),
		// The whole uploaded chain must fit inside one request.
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"chainCertificates": 4`), []byte(`"chainCertificates": 8`), 1),
		// A reply must be able to hold a certificate of the accepted size.
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"upstreamResponseBytes": 65536`), []byte(`"upstreamResponseBytes": 8192`), 1),
		// The tolerated clock skew can never reach the minimum lifetime.
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"leafClockSkewSeconds": 300`), []byte(`"leafClockSkewSeconds": 2592000`), 1),
		// A cached CA certificate outlives the exchange that read it.
		bytes.Replace(enrolmentIssuerLimitsJSON, []byte(`"caCertificateCacheSeconds": 300`), []byte(`"caCertificateCacheSeconds": 5`), 1),
		append(append([]byte{}, enrolmentIssuerLimitsJSON...), []byte(`{}`)...),
	} {
		if _, err := parseEnrolmentIssuerLimits(raw); err == nil {
			t.Fatalf("invalid limits admitted: %s", raw)
		}
	}
}
