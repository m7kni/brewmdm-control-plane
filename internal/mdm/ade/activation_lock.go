package ade

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// ActivationLockStatus is Apple's response_status for POST
// /device/activationlock (ActivationLockStatusResponse). Apple's current
// reference names the field without listing values; the values below are the
// ones Apple's earlier Device Assignment documentation defined. Any other value
// is refused as an invalid response, never guessed.
type ActivationLockStatus string

const (
	// ActivationLockSucceeded: Apple locked the device to the organisation.
	ActivationLockSucceeded ActivationLockStatus = "SUCCESS"
	// ActivationLockNotAccessible: this server cannot reach the serial.
	ActivationLockNotAccessible ActivationLockStatus = "NOT_ACCESSIBLE"
	// ActivationLockOrgNotSupported: the organisation is not in the programme.
	ActivationLockOrgNotSupported ActivationLockStatus = "ORG_NOT_SUPPORTED"
	// ActivationLockDeviceNotSupported: the device type is not supported.
	ActivationLockDeviceNotSupported ActivationLockStatus = "DEVICE_NOT_SUPPORTED"
	// ActivationLockAlreadyLocked: someone has already locked the device.
	ActivationLockAlreadyLocked ActivationLockStatus = "DEVICE_ALREADY_LOCKED"
	// ActivationLockFailed: Apple failed for an unexpected reason.
	ActivationLockFailed ActivationLockStatus = "FAILED"
)

// ActivationLockEscrowKeyLength is the length of the escrow key Apple's bypass
// code sample derives: a 32-byte PBKDF2-SHA256 hash, hex encoded.
const ActivationLockEscrowKeyLength = 64

// ActivationLockAPI is the one Device Assignment write that turns on
// organisation-linked Activation Lock. It is separate from API so readers and
// profile writers never gain it by accident.
type ActivationLockAPI interface {
	ActivationLock(context.Context, ActivationLockRequest) (ActivationLockResult, error)
}

// ActivationLockRequest is Apple's ActivationLockRequest. EscrowKey is the hex
// PBKDF2 hash of a bypass code the caller already holds in sealed custody;
// Apple's escrow_key is optional on the wire, but without it the device locks
// to whoever created the MDM server in the portal, so this client requires it.
// LostMessage is optional and shown on the locked device.
type ActivationLockRequest struct {
	Serial      string
	EscrowKey   string
	LostMessage string
}

func (ActivationLockRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE activation lock request redacted]")
}

// ActivationLockResult is Apple's answer for the one requested serial.
type ActivationLockResult struct {
	Status ActivationLockStatus
}

// Locked reports Apple's SUCCESS: the device is now Activation Locked to the
// organisation under the supplied escrow key.
func (r ActivationLockResult) Locked() bool { return r.Status == ActivationLockSucceeded }

func validActivationLockStatus(s ActivationLockStatus) bool {
	switch s {
	case ActivationLockSucceeded, ActivationLockNotAccessible, ActivationLockOrgNotSupported,
		ActivationLockDeviceNotSupported, ActivationLockAlreadyLocked, ActivationLockFailed:
		return true
	}
	return false
}

func validEscrowKey(key string) bool {
	if len(key) != ActivationLockEscrowKeyLength {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ActivationLock calls Apple's POST /device/activationlock through the same
// session, per-exchange credential revalidation and operation guard as every
// other ADE request. It changes provider state: any error returned after the
// request could have been sent means the outcome is unknown, so the caller
// must keep the bypass code it derived the escrow key from. Invalid input is
// refused before any exchange.
func (c *Client) ActivationLock(ctx context.Context, request ActivationLockRequest) (ActivationLockResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	const op = ADEOperation("activation-lock")
	if !printable(request.Serial, 127) || !validEscrowKey(request.EscrowKey) || (request.LostMessage != "" && !metadataText(request.LostMessage)) {
		return ActivationLockResult{}, failure(op, "invalid-response", 0)
	}
	body, _ := json.Marshal(struct {
		Device      string `json:"device"`
		EscrowKey   string `json:"escrow_key"`
		LostMessage string `json:"lost_message,omitempty"`
	}{request.Serial, request.EscrowKey, request.LostMessage})
	defer clear(body)
	raw, err := c.request(ctx, op, http.MethodPost, "/device/activationlock", body)
	defer clear(raw)
	if err != nil {
		return ActivationLockResult{}, err
	}
	fields, err := object(raw)
	if err != nil {
		return ActivationLockResult{}, failure(op, "invalid-response", 0)
	}
	var status, serial string
	if json.Unmarshal(fields["response_status"], &status) != nil || !validActivationLockStatus(ActivationLockStatus(status)) ||
		json.Unmarshal(fields["serial_number"], &serial) != nil || serial != request.Serial {
		return ActivationLockResult{}, failure(op, "invalid-response", 0)
	}
	return ActivationLockResult{Status: ActivationLockStatus(status)}, nil
}
