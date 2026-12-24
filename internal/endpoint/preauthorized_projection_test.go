package endpoint

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
)

// The digests are the protocol's published vector,
// vectors/valid/preauthorised-claim-proof-projection-v1.json. An agent signs
// the same bytes, so a difference here stops every such agent enrolling.
func TestPreauthorizedProofProjectionMatchesTheProtocolVector(t *testing.T) {
	t.Parallel()
	const hardware = "66666666-6666-4666-8666-666666666666"
	for _, item := range []struct{ name, device, serial, hardware, digest string }{
		{"without identity", "Lab Mac mini SERIAL0001", "", "", "BJmpX91VbI0HJOyexkIduOp5lxEzomFzXbCyrsT_xdM"},
		{"with identity", "Lab Mac mini SERIAL0001", "SERIAL0001", hardware, "911PUfALKNEN6EAuQc0gVyxxC2Em0lU68ogGbOaIei4"},
		{"with escaping", "Lab \"Mac\" \\ café 🖥 a/b", "S/N \"1\\2\" <é&>", hardware, "4UOPWDRHaAfSzZTVAuV8CrpW9X9QUFwrN1VUYUlpgA0"},
	} {
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			projection, err := preauthorizedProofProjection(PreauthorizedClaimInitiationInput{
				EndpointUpdateVariant: "test", ProposedName: item.device,
				PublicKey:    "BNNqjGXr32CUsZAXrcV6xxwqUIRbY8Jjic-GUrsKcK3ZFDmlUdymBmx35XEzkENG5LrvI17nHgkcnfewSIFII-A",
				SerialNumber: item.serial, HardwareUUID: item.hardware,
			},
				uuid.MustParse("11111111-1111-4111-8111-111111111111"), uuid.MustParse("33333333-3333-4333-8333-333333333333"),
				uuid.MustParse("22222222-2222-4222-8222-222222222222"), uuid.MustParse("44444444-4444-4444-8444-444444444444"),
				uuid.MustParse("55555555-5555-4555-8555-555555555555"))
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(append(append([]byte(preauthorizedProjectionDomain), 0), projection...))
			if got := base64.RawURLEncoding.EncodeToString(digest[:]); got != item.digest {
				t.Fatalf("digest = %s, want %s for %s", got, item.digest, projection)
			}
		})
	}
}

// The digests are the protocol's published vector,
// vectors/valid/device-enrollment-preauthorized-initiation-v3.json. Each case
// has the version 2 digest of the same claim, which must not change.
func TestPreauthorizedProofDigestMatchesTheVersion3Vector(t *testing.T) {
	t.Parallel()
	const hardware = "66666666-6666-4666-8666-666666666666"
	for _, item := range []struct{ name, device, serial, hardware, platform, custody, digest, version2 string }{
		{
			"macos", "Studio Mac", `SN "1"\/<&>`, hardware, "macos", "system-keychain-root-helper/v1",
			"ytaFbc7dmEeRucjY-FZcBXO8Y7gOie_nBk6zmq8xvps", "kbk10JcoNRJV4q3O3OTwggxeG1UxgYrKytezNI-MlWw",
		},
		{
			"macos without identity", "Studio Mac", "", "", "macos", "system-keychain-root-helper/v1",
			"RN-8_-pLTmtlT8PMh74FX3gLmUOcq7sQ6mYsHwStE8c", "uTX8H-MXcL2wdGhjuslTf1ylPd7BF5l7Jk6mSgp71h8",
		},
		{
			"linux", `Café "build" <host> \ 1/2 & 😀`, "", "", "linux", "root-key-file-root-signer/v1",
			"xIq0nKdh0B15X056bM9d_dNij159wSoNXAaW1mKEvVM", "A1Pz6z9U6HnApKdDd-PVtS-yHI_k8VlM-9kFqX_rHSk",
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			input := PreauthorizedClaimInitiationInput{
				EndpointUpdateVariant: "test", ProposedName: item.device,
				PublicKey:        "BCGNIhp3zprMOdNnrIA6Qyq1RgmQZoxCP6PmvCSkqwVLuSwmNQJ211u6gWAdIlKvMoW7q2hY4blGApFX5opo4Wk",
				PreAuthorization: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
				SerialNumber:     item.serial, HardwareUUID: item.hardware,
			}
			check := func(input PreauthorizedClaimInitiationInput, want string) {
				t.Helper()
				digest, err := preauthorizedProofBodyDigest(input,
					uuid.MustParse("11111111-1111-4111-8111-111111111111"), uuid.MustParse("33333333-3333-4333-8333-333333333333"),
					uuid.MustParse("22222222-2222-4222-8222-222222222222"), uuid.MustParse("44444444-4444-4444-8444-444444444444"),
					uuid.MustParse("55555555-5555-4555-8555-555555555555"))
				if got := base64.RawURLEncoding.EncodeToString(digest[:]); err != nil || got != want {
					t.Fatalf("digest = %s, %v, want %s", got, err, want)
				}
			}
			check(input, item.version2)
			input.Platform, input.DeviceIdentityCustody = item.platform, item.custody
			check(input, item.digest)
		})
	}
}
