package appsbooks

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"time"
)

type custodyBounds struct {
	FormatVersion, ResponseBytes, RequestSeconds, ConfigRefreshSeconds, UnassignedGraceDays, AssignmentExpansion    int
	LocationDisplayNameBytes, CustodyTokenBytes, CustodyPlaintextBytes, WebhookSecretBytes, WebhookEligibleVersions int
	CustodyCandidateSeconds, WebhookOverlapSeconds, CustodyLockSeconds                                              int
	// The licence worker's bounds are validated where it reads them (protocol.go); the strict reader only admits the keys.
	LicenceBatch, LicenceAttempts, LicencePolls, LicenceObservationSeconds int
}

func readCustodyBounds(raw []byte) (custodyBounds, error) {
	var b custodyBounds
	if strictBindingJSON(raw, &b) != nil {
		return b, ErrInvalid
	}
	values := []int{b.ResponseBytes, b.RequestSeconds, b.ConfigRefreshSeconds, b.UnassignedGraceDays, b.AssignmentExpansion, b.LocationDisplayNameBytes, b.CustodyTokenBytes, b.CustodyPlaintextBytes, b.WebhookSecretBytes, b.WebhookEligibleVersions, b.CustodyCandidateSeconds, b.WebhookOverlapSeconds, b.CustodyLockSeconds}
	for _, v := range values {
		if v <= 0 {
			return b, ErrInvalid
		}
	}
	if b.CustodyPlaintextBytes > math.MaxInt-b.ResponseBytes {
		return b, ErrInvalid
	}
	if b.FormatVersion != 1 || b.CustodyTokenBytes > b.CustodyPlaintextBytes || b.WebhookSecretBytes > b.CustodyPlaintextBytes {
		return b, ErrInvalid
	}
	for _, v := range []int{b.RequestSeconds, b.CustodyCandidateSeconds, b.WebhookOverlapSeconds, b.CustodyLockSeconds} {
		// #nosec G115 -- every value was proven positive above; the unsigned comparison prevents duration overflow.
		if uint64(v) > uint64(math.MaxInt64/int64(time.Second)) {
			return b, ErrInvalid
		}
	}
	return b, nil
}

// LocationTokenLimit returns the byte limit for a complete encoded Apple token.
func LocationTokenLimit() (int, error) {
	bounds, err := readCustodyBounds(limitsJSON)
	return bounds.CustodyTokenBytes, err
}

// Validate duplicate keys at every nesting depth before closed typed decoding.
func strictBindingJSON(raw []byte, destination any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func() error
	walk = func() error {
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				s, ok := key.(string)
				if !ok || seen[s] {
					return ErrInvalid
				}
				seen[s] = true
				if err = walk(); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err = walk(); err != nil {
					return err
				}
			}
		default:
			return ErrInvalid
		}
		_, err = d.Token()
		return err
	}
	if walk() != nil {
		return ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalid
	}
	typed := json.NewDecoder(bytes.NewReader(raw))
	typed.DisallowUnknownFields()
	if typed.Decode(destination) != nil {
		return ErrInvalid
	}
	return nil
}
