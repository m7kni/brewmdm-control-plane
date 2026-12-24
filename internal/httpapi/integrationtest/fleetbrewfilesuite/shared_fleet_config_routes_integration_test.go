package fleetbrewfilesuite

import (
	"context"
)

type fleetHTTPReady struct{}

func (fleetHTTPReady) Ready(context.Context) error { return nil }
