package ade

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

//go:embed ade-onboarding-limits.v1.json
var onboardingLimitsJSON []byte

type OnboardingLimits struct {
	FormatVersion         int `json:"formatVersion"`
	CMSBytes              int `json:"cmsBytes"`
	PayloadBytes          int `json:"payloadBytes"`
	BodyBytes             int `json:"bodyBytes"`
	CertificateBytes      int `json:"certificateBytes"`
	CMSDepth              int `json:"cmsDepth"`
	Recipients            int `json:"recipients"`
	CandidateSeconds      int `json:"candidateSeconds"`
	OperationSeconds      int `json:"operationSeconds"`
	ProviderSeconds       int `json:"providerSeconds"`
	LockSeconds           int `json:"lockSeconds"`
	ParallelJobs          int `json:"parallelJobs"`
	ValidationsPerMinute  int `json:"validationsPerMinute"`
	ValidationsPerHour    int `json:"validationsPerHour"`
	ValidationsPerKey     int `json:"validationsPerKey"`
	StartsPerHour         int `json:"startsPerHour"`
	ServerIdentifierBytes int `json:"serverIdentifierBytes"`
	MetadataBytes         int `json:"metadataBytes"`
}

func OnboardingLimitsV1() (OnboardingLimits, error) {
	var out OnboardingLimits
	if strictOnboardingJSON(onboardingLimitsJSON, &out) != nil || out.FormatVersion != 1 || out.PayloadBytes != maxTokenBytes || out.CMSBytes <= 0 || out.CMSBytes > 1<<20 || out.BodyBytes <= out.CMSBytes || out.CertificateBytes <= 0 || out.CMSDepth <= 0 || out.Recipients != 1 || out.CandidateSeconds <= 0 || out.OperationSeconds <= 0 || out.ProviderSeconds <= 0 || out.LockSeconds <= 0 || out.ParallelJobs != 1 || out.ValidationsPerMinute <= 0 || out.ValidationsPerHour <= 0 || out.ValidationsPerKey <= 0 || out.StartsPerHour <= 0 || out.ServerIdentifierBytes != 255 || out.MetadataBytes != 1024 {
		return out, ErrCustodyUnavailable
	}
	return out, nil
}

var (
	ErrOnboardingDisabled  = errors.New("ADE onboarding disabled")
	ErrOnboardingForbidden = errors.New("ADE fresh native owner required")
	ErrOnboardingPending   = errors.New("ADE onboarding pending")
	// ErrOnboardingStale includes an authenticated custody base changed while
	// onboarding waited for its resource locks, including a concurrent Start.
	ErrOnboardingStale               = errors.New("ADE onboarding stale")
	ErrOnboardingAcknowledgment      = errors.New("ADE onboarding acknowledgment required")
	ErrOnboardingInvalid             = errors.New("ADE onboarding invalid request")
	ErrOnboardingUploadInvalid       = errors.New("ADE upload invalid")
	ErrOnboardingRateLimited         = errors.New("ADE onboarding rate limited")
	ErrOnboardingProviderUnavailable = errors.New("ADE provider unavailable")
)

type OnboardingEnvelope interface {
	TokenEnvelope
	SealADEOnboardingKey(context.Context, string, []byte) (brewcrypto.SealedADEOnboarding, error)
	OpenADEOnboardingKey(context.Context, string, brewcrypto.SealedADEOnboarding) ([]byte, error)
	SealADEOnboardingState(context.Context, string, []byte) (brewcrypto.SealedADEOnboarding, error)
	OpenADEOnboardingState(context.Context, string, brewcrypto.SealedADEOnboarding) ([]byte, error)
	SealADEOnboardingCandidate(context.Context, string, []byte) (brewcrypto.SealedADEOnboarding, error)
	OpenADEOnboardingCandidate(context.Context, string, brewcrypto.SealedADEOnboarding) ([]byte, error)
}

type OnboardingStartRequest struct {
	Mode                        string  `json:"mode"`
	RotationReason              *string `json:"rotationReason,omitempty"`
	AcknowledgePriorKeyIncident *bool   `json:"acknowledgePriorKeyIncident,omitempty"`
}

func (r OnboardingStartRequest) valid() bool {
	switch r.Mode {
	case "initial", "renew", "adopt-instance-key":
		return r.RotationReason == nil && r.AcknowledgePriorKeyIncident == nil
	case "rotate-key":
		if r.RotationReason == nil || r.AcknowledgePriorKeyIncident == nil || !*r.AcknowledgePriorKeyIncident {
			return false
		}
		switch *r.RotationReason {
		case "key-missing", "key-unusable", "key-compromised", "certificate-expired", "planned-rotation":
			return true
		}
	}
	return false
}

type OnboardingStartResult struct {
	SessionID        string  `json:"sessionId"`
	Mode             string  `json:"mode"`
	CertificatePEM   string  `json:"certificatePem"`
	BaseVersion      *string `json:"baseVersion"`
	InventoryStale   bool    `json:"inventoryStale"`
	PriorKeyIncident *string `json:"priorKeyIncident"`
}
type OnboardingPreview struct {
	CandidateID string    `json:"candidateId"`
	Deadline    time.Time `json:"deadline"`
	ServerUUID  string    `json:"serverUUID"`
	ServerName  string    `json:"serverName"`
	ExpiresAt   time.Time `json:"expiresAt"`
	AccountHint string    `json:"accountHint"`
	// AccountHintChanged is true when activation needs the account-hint
	// acknowledgment: the hint changed and it is not another admin of the
	// same server and organisation (accountHintNeedsAcknowledgment).
	AccountHintChanged bool `json:"accountHintChanged"`
}
type OnboardingStatus struct {
	State               string                 `json:"state"`
	ActiveVersion       *string                `json:"activeVersion"`
	ServerUUID          *string                `json:"serverUUID"`
	ServerName          *string                `json:"serverName"`
	ExpiresAt           *time.Time             `json:"expiresAt"`
	AccountHint         *string                `json:"accountHint"`
	Pending             *OnboardingStartResult `json:"pending"`
	Candidate           *OnboardingPreview     `json:"candidate"`
	RenewalRequired     bool                   `json:"renewalRequired"`
	KeyRotationRequired bool                   `json:"keyRotationRequired"`
	InventoryStale      bool                   `json:"inventoryStale"`
}
type OnboardingActivateRequest struct {
	CandidateID                  string `json:"candidateId"`
	ExpectedServerUUID           string `json:"expectedServerUUID"`
	AcknowledgeAccountHintChange bool   `json:"acknowledgeAccountHintChange"`
}
type OnboardingAbandonRequest struct {
	ExpectedBaseVersion             *string `json:"expectedBaseVersion"`
	AcknowledgePortalMayHaveChanged bool    `json:"acknowledgePortalMayHaveChanged"`
}

type onboardingProvenance struct {
	Version           int    `json:"version"`
	SessionID         string `json:"session_id"`
	IntentID          string `json:"intent_id"`
	CandidateID       string `json:"candidate_id"`
	KeyID             string `json:"key_id"`
	CertificateDigest string `json:"certificate_digest"`
}
type onboardingTokenBinding struct {
	tokenBinding
	Onboarding *onboardingProvenance `json:"onboarding,omitempty"`
}

func (onboardingTokenBinding) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE onboarding binding redacted]")
}

func onboardingServerIdentifier(s string) bool {
	limits, err := OnboardingLimitsV1()
	return err == nil && printable(s, limits.ServerIdentifierBytes)
}
func onboardingMetadataText(s string) bool {
	limits, err := OnboardingLimitsV1()
	return err == nil && len(s) <= limits.MetadataBytes && metadataText(s)
}

func localID(s string) bool {
	return canonicalid.Valid(s)
}
func idempotencyIdentity(s string) bool {
	if len(s) < 16 || len(s) > 512 {
		return false
	}
	for _, b := range []byte(s) {
		if b < 33 || b > 126 {
			return false
		}
	}
	return true
}
func utcInstant(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }

// Validate duplicates at every object depth before strict typed decoding. Unknown
// fields, trailing data, and payloads outside the immutable envelope bound refuse.
func requiredOnboardingFields(raw []byte, names ...string) bool {
	fields, err := object(raw)
	if err != nil || len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return false
		}
	}
	return true
}

func strictOnboardingJSON(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > maxTokenBytes {
		return ErrCustodyUnavailable
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if walkOnboardingJSON(d, 0) != nil {
		return ErrCustodyUnavailable
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrCustodyUnavailable
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return ErrCustodyUnavailable
	}
	return nil
}
func walkOnboardingJSON(d *json.Decoder, depth int) error {
	if depth > 8 {
		return ErrCustodyUnavailable
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			s, ok := k.(string)
			if err != nil || !ok || seen[s] {
				return ErrCustodyUnavailable
			}
			seen[s] = true
			if walkOnboardingJSON(d, depth+1) != nil {
				return ErrCustodyUnavailable
			}
		}
		closing, err := d.Token()
		if err != nil || closing != json.Delim('}') {
			return ErrCustodyUnavailable
		}
	case '[':
		for d.More() {
			if walkOnboardingJSON(d, depth+1) != nil {
				return ErrCustodyUnavailable
			}
		}
		closing, err := d.Token()
		if err != nil || closing != json.Delim(']') {
			return ErrCustodyUnavailable
		}
	default:
		return ErrCustodyUnavailable
	}
	return nil
}
