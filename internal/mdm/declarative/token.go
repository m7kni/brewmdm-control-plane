package declarative

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
)

// #nosec G101 -- this is a public domain-separation label, not a credential.
const declarationsTokenDomain = "brewmdm.ddm.declarations-token.v1"

type Item struct {
	Identifier  string `json:"Identifier"`
	ServerToken string `json:"ServerToken"`
}

// DeclarationsToken returns the domain-separated token for the declarations
// available to an enrolment.
func DeclarationsToken(items []Item) string {
	ordered := append([]Item(nil), items...)
	sort.Slice(ordered, func(left, right int) bool {
		if ordered[left].Identifier == ordered[right].Identifier {
			return ordered[left].ServerToken < ordered[right].ServerToken
		}
		return ordered[left].Identifier < ordered[right].Identifier
	})

	hash := sha256.New()
	_, _ = hash.Write([]byte(declarationsTokenDomain))
	for _, item := range ordered {
		_, _ = hash.Write([]byte(item.Identifier))
		_, _ = hash.Write([]byte{'\x1f'})
		_, _ = hash.Write([]byte(item.ServerToken))
		_, _ = hash.Write([]byte{'\x1e'})
	}
	return hex.EncodeToString(hash.Sum(nil))
}
