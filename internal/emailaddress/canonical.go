// Package emailaddress holds the one address grammar of the instance: the
// canonical form a verified contact is stored, matched and searched by.
package emailaddress

import (
	"errors"
	"strings"

	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

var errInvalid = errors.New("email address is invalid")

// limits are the protocol-owned bounds of the address grammar.
type limits struct {
	address, local, domain, label uint64
}

// Canonical validates the conservative ASCII address grammar under the
// protocol bounds. It preserves local-part bytes exactly and lowercases only
// ASCII domain letters.
func Canonical(address string) (string, error) {
	return canonical(address, limits{
		address: wave4auth.EmailMagicLinkV1CanonicalEmailAddressUTF8Bytes,
		local:   wave4auth.EmailMagicLinkV1CanonicalEmailLocalPartUTF8Bytes,
		domain:  wave4auth.EmailMagicLinkV1CanonicalEmailDomainUTF8Bytes,
		label:   wave4auth.EmailMagicLinkV1CanonicalEmailDomainLabelUTF8Bytes,
	})
}

func canonical(address string, bounds limits) (string, error) {
	if address == "" || uint64(len(address)) > bounds.address || !asciiOnly(address) {
		return "", errInvalid
	}
	separator := strings.LastIndexByte(address, '@')
	if separator <= 0 || separator != strings.IndexByte(address, '@') || separator == len(address)-1 {
		return "", errInvalid
	}
	local := address[:separator]
	domain := address[separator+1:]
	if uint64(len(local)) > bounds.local || uint64(len(domain)) > bounds.domain || !validDotAtom(local) || !validDomain(domain, bounds.label) {
		return "", errInvalid
	}
	return local + "@" + strings.ToLower(domain), nil
}

func asciiOnly(value string) bool {
	for index := range len(value) {
		if value[index] > 0x7f {
			return false
		}
	}
	return true
}

func validDotAtom(local string) bool {
	if local == "" || local[0] == '.' || local[len(local)-1] == '.' {
		return false
	}
	previousDot := false
	for index := range len(local) {
		character := local[index]
		if character == '.' {
			if previousDot {
				return false
			}
			previousDot = true
			continue
		}
		previousDot = false
		if !dotAtomCharacter(character) {
			return false
		}
	}
	return true
}

func dotAtomCharacter(character byte) bool {
	if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' {
		return true
	}
	return strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", rune(character))
}

func validDomain(domain string, labelLimit uint64) bool {
	if domain == "" || domain[0] == '.' || domain[len(domain)-1] == '.' {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || uint64(len(label)) > labelLimit || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := range len(label) {
			if !domainCharacter(label[index]) {
				return false
			}
		}
	}
	return true
}

func domainCharacter(character byte) bool {
	return character >= 'a' && character <= 'z' ||
		character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9' ||
		character == '-'
}
