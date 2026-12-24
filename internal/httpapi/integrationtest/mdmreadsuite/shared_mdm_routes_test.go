package mdmreadsuite

import (
	"context"
)

type mdmRouterReadiness struct{}

func (mdmRouterReadiness) Ready(context.Context) error { return nil }
