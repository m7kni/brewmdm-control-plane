// Package declarative provides the pure core shared by the declarative MDM
// transport and store adapters.
package declarative

import (
	"context"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

type Request struct {
	EnrolmentID           uuid.UUID
	Channel               mdmboundary.EnrolmentChannel
	Endpoint              string
	Data                  []byte
	SignerCertificateDER  []byte `json:"-"`
	RequireIssuedIdentity bool   `json:"-"`
	// AuthenticationGeneration is server-side signed admission evidence,
	// not a value supplied by a device in Data.
	AuthenticationGeneration uuid.UUID `json:"-"`
	// DeferDispatch lets the signed transport accept a recorder to call only
	// after it writes the complete payload response.
	DeferDispatch func(func(context.Context)) `json:"-"`
}

type Response struct {
	ContentType string
	Body        []byte
	dispatch    declarationDispatch
}

type Engine interface {
	Serve(ctx context.Context, request Request) (Response, error)
}
