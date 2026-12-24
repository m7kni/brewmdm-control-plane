package fleetbrewfilesuite

import (
	"crypto/sha256"
)

func profileRemovalHTTPDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}
