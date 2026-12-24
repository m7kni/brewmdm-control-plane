package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
)

//go:embed enrolment-issuer-limits.v1.json
var enrolmentIssuerLimitsJSON []byte

// EnrolmentIssuerLimits bounds the external enrolment identity issuer: its
// Owner configuration and every request BrewMDM makes to the operator's CA.
// They are the only source of these numbers.
type EnrolmentIssuerLimits struct {
	// RequestBytes caps every Owner request body.
	RequestBytes          uint64 `json:"requestBytes"`
	DisplayNameCharacters uint64 `json:"displayNameCharacters"`
	URLBytes              uint64 `json:"urlBytes"`
	CAIdentifierBytes     uint64 `json:"caIdentifierBytes"`
	ChallengeBytes        uint64 `json:"challengeBytes"`
	// ChainCertificates is how many certificates an uploaded chain may hold:
	// one self-signed anchor and its intermediates.
	ChainCertificates uint64 `json:"chainCertificates"`
	// CertificateBytes bounds the DER of each uploaded certificate and of the
	// identity certificate the CA returns.
	CertificateBytes uint64 `json:"certificateBytes"`
	// UpstreamTimeoutSeconds bounds one whole exchange with the CA.
	UpstreamTimeoutSeconds uint64 `json:"upstreamTimeoutSeconds"`
	// UpstreamResponseBytes caps every response body read from the CA.
	UpstreamResponseBytes uint64 `json:"upstreamResponseBytes"`
	// UpstreamConcurrentRequests caps simultaneous signing requests, so a
	// hanging CA cannot exhaust the server.
	UpstreamConcurrentRequests uint64 `json:"upstreamConcurrentRequests"`
	// TokenAttemptIntervalSeconds is the shortest time between two upstream
	// attempts for one enrolment token.
	TokenAttemptIntervalSeconds uint64 `json:"tokenAttemptIntervalSeconds"`
	// CACertificateCacheSeconds is how long the CA's capabilities and
	// certificates are reused before they are read again.
	CACertificateCacheSeconds uint64 `json:"caCertificateCacheSeconds"`
	// LeafLifetimeDaysMinimum is the shortest identity lifetime accepted from
	// the CA.
	LeafLifetimeDaysMinimum uint64 `json:"leafLifetimeDaysMinimum"`
	// LeafClockSkewSeconds tolerates a CA clock slightly ahead of the server.
	LeafClockSkewSeconds uint64 `json:"leafClockSkewSeconds"`
	// RevocationsPage is how many certificates one page of the
	// revocations-due list holds.
	RevocationsPage uint64 `json:"revocationsPage"`
	// FailuresBeforeUnavailable is the run of failed upstream attempts after
	// which the issuer is reported unavailable.
	FailuresBeforeUnavailable uint64 `json:"failuresBeforeUnavailable"`
}

// EnrolmentIssuerLimitsV1 reads api/enrolment-issuer-limits.v1.json.
func EnrolmentIssuerLimitsV1() (EnrolmentIssuerLimits, error) {
	return parseEnrolmentIssuerLimits(enrolmentIssuerLimitsJSON)
}

func parseEnrolmentIssuerLimits(raw []byte) (EnrolmentIssuerLimits, error) {
	invalid := errors.New("invalid enrolment issuer limits")
	var out EnrolmentIssuerLimits
	fields := map[string]*uint64{
		"requestBytes": &out.RequestBytes, "displayNameCharacters": &out.DisplayNameCharacters, "urlBytes": &out.URLBytes,
		"caIdentifierBytes": &out.CAIdentifierBytes, "challengeBytes": &out.ChallengeBytes, "chainCertificates": &out.ChainCertificates,
		"certificateBytes": &out.CertificateBytes, "upstreamTimeoutSeconds": &out.UpstreamTimeoutSeconds,
		"upstreamResponseBytes": &out.UpstreamResponseBytes, "upstreamConcurrentRequests": &out.UpstreamConcurrentRequests,
		"tokenAttemptIntervalSeconds": &out.TokenAttemptIntervalSeconds, "caCertificateCacheSeconds": &out.CACertificateCacheSeconds,
		"leafLifetimeDaysMinimum": &out.LeafLifetimeDaysMinimum, "leafClockSkewSeconds": &out.LeafClockSkewSeconds,
		"revocationsPage": &out.RevocationsPage, "failuresBeforeUnavailable": &out.FailuresBeforeUnavailable,
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return EnrolmentIssuerLimits{}, invalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return EnrolmentIssuerLimits{}, invalid
		}
		seen[key] = true
		var number uint64
		if decoder.Decode(&number) != nil {
			return EnrolmentIssuerLimits{}, invalid
		}
		if key == "formatVersion" {
			if number != 1 {
				return EnrolmentIssuerLimits{}, invalid
			}
			continue
		}
		field, ok := fields[key]
		if !ok || number == 0 || number >= math.MaxInt32 {
			return EnrolmentIssuerLimits{}, invalid
		}
		*field = number
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seen["formatVersion"] || len(seen) != len(fields)+1 {
		return EnrolmentIssuerLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return EnrolmentIssuerLimits{}, invalid
	}
	// The uploaded chain travels as PEM (base64 plus line breaks and armour)
	// beside the URL and the challenge in one request, and a reply from the CA
	// must be able to hold one certificate of the largest accepted size.
	chain := out.ChainCertificates * (base64Length(out.CertificateBytes)*65/64 + 64)
	if chain+out.URLBytes+out.ChallengeBytes+out.CAIdentifierBytes >= out.RequestBytes || out.UpstreamResponseBytes < 2*out.CertificateBytes ||
		out.LeafClockSkewSeconds >= out.LeafLifetimeDaysMinimum*86400 || out.CACertificateCacheSeconds < out.UpstreamTimeoutSeconds {
		return EnrolmentIssuerLimits{}, invalid
	}
	return out, nil
}
