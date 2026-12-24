package endpoint

import (
	"time"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func preauthorizedReservationFits(now, authorizationExpiresAt time.Time) bool {
	return !now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2PreauthorizationReservationLifetimeSeconds) * time.Second).After(authorizationExpiresAt)
}

func preauthorizedAuthorizationLive(now, authorizationExpiresAt time.Time) bool {
	return authorizationExpiresAt.After(now)
}
