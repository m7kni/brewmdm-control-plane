package email

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"net/mail"
	"regexp"
	"strings"

	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

func validateMessage(message Message, recipientLimit uint64) error {
	if len(message.To) == 0 || uint64(len(message.To)) > recipientLimit || !validAddress(message.From.Address) || !validDisplayName(message.From.Name) || !validHeaderValue(message.Subject) || message.Subject == "" || message.HTML == "" || message.Text == "" {
		return ErrUnavailable
	}
	if message.ReplyTo != nil && (!validAddress(message.ReplyTo.Address) || !validDisplayName(message.ReplyTo.Name)) {
		return ErrUnavailable
	}
	for _, recipient := range message.To {
		if !validAddress(recipient) {
			return ErrUnavailable
		}
	}
	for name, value := range message.Headers {
		if !allowedHeader(name) || !validHeaderValue(value) {
			return ErrUnavailable
		}
	}
	return validateCSVAttachments(message)
}

// The caller generates names from report type and dates, not from input labels.
var csvFilenamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.csv$`)

func validateCSVAttachments(message Message) error {
	if len(message.CSVAttachments) == 0 {
		return nil
	}
	if len(message.To) != 1 {
		return ErrUnavailable
	}
	remaining := emaillimits.EmailV1SmtpMaximumMessageBytes
	for _, body := range []string{message.Text, message.HTML} {
		if uint64(len(body)) > remaining {
			return ErrAttachmentTooLarge
		}
		remaining -= uint64(len(body))
	}
	for _, file := range message.CSVAttachments {
		if len(file.Content) == 0 || !csvFilenamePattern.MatchString(file.Filename) {
			return ErrUnavailable
		}
		// Charge a lower bound before allocating either transport's encoding.
		// Each transport checks its complete envelope separately.
		for _, size := range []uint64{uint64(len(file.Filename)), 4 * ((uint64(len(file.Content)) + 2) / 3)} {
			if size > remaining {
				return ErrAttachmentTooLarge
			}
			remaining -= size
		}
	}
	return nil
}

// CanonicalRecipient returns the validated addr-spec used by sending and by
// quota callers before they derive an opaque key.
func CanonicalRecipient(value string) (string, error) {
	if !validAddress(value) {
		return "", ErrUnavailable
	}
	return value, nil
}

// RecipientQuotaDigest derives the fixed-width opaque address key for the
// quota layer. Callers must provide account-scoped HMAC key material and must
// persist only the returned digest, never the canonical address.
func RecipientQuotaDigest(key []byte, canonicalRecipient string) ([]byte, error) {
	if len(key) == 0 || !validAddress(canonicalRecipient) || uint64(sha256.Size) != emaillimits.EmailV1SendAddressDigestBytes {
		return nil, ErrUnavailable
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(canonicalRecipient))
	digest := mac.Sum(nil)
	if uint64(len(digest)) != emaillimits.EmailV1SendAddressDigestBytes {
		clearSecret(digest)
		return nil, errors.New("email quota digest is unavailable")
	}
	return digest, nil
}

func validAddress(value string) bool {
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value && parsed.Name == ""
}

func validDisplayName(value string) bool {
	return !strings.ContainsAny(value, "\r\n")
}

func validHeaderValue(value string) bool {
	return value != "" && !strings.ContainsAny(value, "\r\n")
}

func allowedHeader(name string) bool {
	switch name {
	case "In-Reply-To", "References", "List-Unsubscribe", "List-Unsubscribe-Post":
		return true
	}
	return strings.HasPrefix(name, "X-") && len(name) > len("X-") && !strings.ContainsAny(name, " \t\r\n:")
}

func validAccountID(value string) bool {
	if len(value) == 0 || strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validSMTPHost(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\r\n/@")
}
