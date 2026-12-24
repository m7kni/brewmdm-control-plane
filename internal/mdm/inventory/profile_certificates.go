package inventory

import (
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// certificatePayloadTypes are the profile payloads that install a
// certificate or an identity into a keychain.
var certificatePayloadTypes = map[string]bool{
	"com.apple.security.root":   true,
	"com.apple.security.pkcs1":  true,
	"com.apple.security.pem":    true,
	"com.apple.security.pkcs12": true,
	"com.apple.security.scep":   true,
	"com.apple.security.acme":   true,
}

// InstallProfileCarriesCertificate reports whether a stored InstallProfile
// command's profile, signed or not, has a certificate or identity payload.
// A command or profile it cannot read is false: the scheduled query still
// covers it at the next cadence.
func InstallProfileCarriesCertificate(command []byte) bool {
	var envelope struct {
		Command struct {
			RequestType string `plist:"RequestType"`
			Payload     []byte `plist:"Payload"`
		} `plist:"Command"`
	}
	if plist.Unmarshal(command, &envelope) != nil || envelope.Command.RequestType != "InstallProfile" || len(envelope.Command.Payload) == 0 {
		return false
	}
	return profileCarriesCertificate(envelope.Command.Payload)
}

func profileCarriesCertificate(profile []byte) bool {
	var document struct {
		PayloadContent []struct {
			PayloadType string `plist:"PayloadType"`
		} `plist:"PayloadContent"`
	}
	if plist.Unmarshal(profile, &document) != nil {
		signed, err := pkcs7.Parse(profile)
		if err != nil || len(signed.Content) == 0 || plist.Unmarshal(signed.Content, &document) != nil {
			return false
		}
	}
	for _, payload := range document.PayloadContent {
		if certificatePayloadTypes[payload.PayloadType] {
			return true
		}
	}
	return false
}
