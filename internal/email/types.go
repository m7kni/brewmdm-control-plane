// Package email provides the explicitly selected transactional email boundary.
package email

import (
	"context"
	"errors"
	"slices"
)

const (
	TransportCloudflareAPI = "cloudflare-api"
	TransportSMTP          = "smtp"
)

var ErrUnavailable = errors.New("email is unavailable")

// ErrAttachmentTooLarge is returned only before a transport attempt. A caller
// may use it to send a separately rendered notice without the files.
var ErrAttachmentTooLarge = errors.New("email attachments exceed the message size limit")

// Address is an RFC 5322 addr-spec with an optional display name.
type Address struct {
	Address string
	Name    string
}

// CSVAttachment contains already authorised CSV bytes and their generated file name.
type CSVAttachment struct {
	Filename string
	Content  []byte
}

// Message contains both renderings required for transactional delivery. A
// message with CSV files must have exactly one recipient. The caller owns
// recipient eligibility and must not change the bytes during Send.
type Message struct {
	To             []string
	From           Address
	ReplyTo        *Address
	Subject        string
	HTML           string
	Text           string
	Headers        map[string]string
	CSVAttachments []CSVAttachment
}

type Receipt struct {
	Transport        string
	Delivered        []string
	Queued           []string
	PermanentBounces []string
	// PriorAttemptInDoubt means an earlier attempt in this Send may have
	// been accepted. A later bounce does not rule that out.
	PriorAttemptInDoubt bool
}

// Accepted reports whether the provider queued or delivered this recipient
// in the final response. A permanent bounce takes precedence over either.
// Acceptance is not proof that the message reached the recipient's inbox.
func (receipt Receipt) Accepted(recipient string) bool {
	return !slices.Contains(receipt.PermanentBounces, recipient) &&
		(slices.Contains(receipt.Delivered, recipient) || slices.Contains(receipt.Queued, recipient))
}

type Sender interface {
	Send(context.Context, Message) (Receipt, error)
}

// Config contains an already validated, explicitly selected transport. Secret
// fields intentionally remain unexported and are never exposed through a
// formatter.
type Config struct {
	Enabled   bool
	Transport string
	From      Address

	cloudflareAccountID string
	cloudflareAPIToken  secret
	smtpHost            string
	smtpPort            uint64
	smtpUsername        string
	smtpPassword        secret
}

func (Config) String() string   { return "email.Config([REDACTED])" }
func (Config) GoString() string { return "email.Config([REDACTED])" }

type secret struct{ material []byte }

func newSecret(value string) secret { return secret{material: append([]byte(nil), value...)} }

func (value secret) bytes() []byte { return append([]byte(nil), value.material...) }

func clearSecret(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
