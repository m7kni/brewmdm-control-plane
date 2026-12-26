package enrol

import (
	_ "embed"
	"encoding/json"
	"errors"
)

//go:embed acme-issuer-limits.v1.json
var acmeIngressLimitsJSON []byte

type acmeIssuerLimits struct {
	FormatVersion                   int   `json:"formatVersion"`
	RequestBytes                    int64 `json:"requestBytes"`
	CBORMaxNestedLevels             int   `json:"cborMaxNestedLevels"`
	CBORMaxArrayElements            int   `json:"cborMaxArrayElements"`
	CBORMaxMapPairs                 int   `json:"cborMaxMapPairs"`
	RSAAccountMinBits               int   `json:"rsaAccountMinBits"`
	PermanentIdentifierBytes        int   `json:"permanentIdentifierBytes"`
	NonceLifetimeMinutes            int32 `json:"nonceLifetimeMinutes"`
	AttestationMinChainCertificates int   `json:"attestationMinChainCertificates"`
	OpenOrdersPerAccount            int   `json:"openOrdersPerAccount"`
	AccountOrdersLimit              int   `json:"accountOrdersLimit"`
	UnusedAccountMinutes            int32 `json:"unusedAccountMinutes"`
	UnprovenAccounts                int   `json:"unprovenAccounts"`
}

func parseACMEIssuerLimits(raw []byte) (acmeIssuerLimits, error) {
	var limits acmeIssuerLimits
	if err := json.Unmarshal(raw, &limits); err != nil {
		return acmeIssuerLimits{}, err
	}
	if limits.FormatVersion != 1 || limits.RequestBytes <= 0 ||
		limits.CBORMaxNestedLevels <= 0 || limits.CBORMaxArrayElements <= 0 || limits.CBORMaxMapPairs <= 0 ||
		limits.RSAAccountMinBits <= 0 || limits.PermanentIdentifierBytes <= 0 || limits.NonceLifetimeMinutes <= 0 ||
		limits.AttestationMinChainCertificates <= 0 || limits.OpenOrdersPerAccount <= 0 || limits.AccountOrdersLimit <= 0 ||
		limits.UnusedAccountMinutes <= 0 || limits.UnprovenAccounts <= 0 {
		return acmeIssuerLimits{}, errors.New("invalid embedded ACME issuer limits")
	}
	return limits, nil
}

var acmeIngressLimits = func() acmeIssuerLimits {
	limits, err := parseACMEIssuerLimits(acmeIngressLimitsJSON)
	if err != nil {
		panic(err.Error())
	}
	return limits
}()

// MaximumIngressRequestBytes is the largest enrolment request body any ACME,
// SCEP or machine-information ingress accepts.
func MaximumIngressRequestBytes() int64 {
	return max(acmeIngressLimits.RequestBytes, int64(maxSCEPRequestBytes))
}
