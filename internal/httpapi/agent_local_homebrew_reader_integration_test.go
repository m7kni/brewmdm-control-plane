package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAuthenticatedHTTPV6ReaderBindsExactCandidate(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	const (
		v6    = "urn:brewmdm:protocol:reader-capability-candidate:v6"
		local = "local-homebrew-writes-reader/v1"
		safe  = deviceauthv2.UpgradeSafetyReaderCapabilityV1
	)
	readers := []string{local, safe}
	// This checks the exact challenge digest, signs it, and verifies that the
	// issued session retained precisely the authenticated readers.
	f.session(t, "local-homebrew-v6", v6, readers)

	older := f.candidate(deviceauthv2.ReaderCapabilityCandidateSchemaIDV5, []string{safe, protocol.VisibilityCapabilityV1})
	f.session(t, "local-homebrew-unrelated-v5", deviceauthv2.ReaderCapabilityCandidateSchemaIDV5, []string{safe, protocol.VisibilityCapabilityV1})
	body := f.candidate(v6, readers)
	var compact bytes.Buffer
	if err := json.Compact(&compact, body); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		body []byte
	}{
		{"reserialised-v6", compact.Bytes()},
		{"unrelated-v5", older},
	} {
		t.Run(test.name, func(t *testing.T) {
			challenge := requestDeviceAuthenticationChallenge(t, f.router, body)
			proof := signedDeviceAuthenticationSubmission(t, f.privateKey, challenge, authCandidateDigest(test.body))
			response := requestDeviceAuthenticationSession(t, f.router, proof, "local-homebrew-refused-"+test.name)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("changed candidate proof status = %d, want 401", response.Code)
			}
			var issued bool
			if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM device_sessions WHERE authentication_challenge_id=$1)`, challenge.ChallengeID).Scan(&issued); err != nil || issued {
				t.Fatalf("changed proof issued a session = %t, error = %v", issued, err)
			}
		})
	}
}
