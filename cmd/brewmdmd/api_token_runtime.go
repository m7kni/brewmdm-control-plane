package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
)

// The serving daemon admits the three named read scopes on their existing
// masked GETs. Other compositions still get the default-off token service.
func newServingAPITokenService(pool *pgxpool.Pool) (*apitoken.Service, error) {
	service, err := apitoken.NewService(pool)
	if err != nil {
		return nil, err
	}
	return service.EnableReadScopes(), nil
}
