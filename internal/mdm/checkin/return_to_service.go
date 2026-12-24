package checkin

import (
	"crypto/sha256"
	"errors"
	"strings"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// ReturnToServiceRequest contains no retained request body or signature. The
// body digest is diagnostics, not freshness or authority; the request has no nonce.
type ReturnToServiceRequest struct {
	UDID       string
	BodySHA256 [32]byte
}

func decodeCheckin(body []byte) (any, error) {
	var fields map[string]any
	if err := plist.Unmarshal(body, &fields); err != nil {
		return nil, err
	}
	if fields["MessageType"] != "ReturnToService" {
		return mdm.DecodeCheckin(body)
	}
	for _, key := range []string{"EnrollmentID", "EnrollmentUserID", "UserID", "UserShortName"} {
		if _, present := fields[key]; present {
			return nil, errors.New("RTS device channel required")
		}
	}
	udid, ok := fields["UDID"].(string)
	if !ok || udid == "" || len(udid) > 255 || strings.TrimSpace(udid) != udid {
		return nil, errors.New("invalid RTS UDID")
	}
	if channel, err := mdmboundary.ResolveEnrolmentChannel(&mdm.Enrollment{UDID: udid}); err != nil || channel.Type != "device" || channel.UserChannelID != "" {
		return nil, errors.New("invalid RTS channel")
	}
	return &ReturnToServiceRequest{UDID: udid, BodySHA256: sha256.Sum256(body)}, nil
}
