package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// Profile layering ships on with MDM (#1566). Without MDM the authoring
// service is not composed, and startup refuses to run without MDM while any
// layer-owned unit is still live.
func newMDMLayerRuntime(ctx context.Context, process config.Config, pool *pgxpool.Pool, sessions *auth.Store, pageItems uint64) (*httpapi.MDMLayerRoutesConfig, *layercompose.Authoring, error) {
	if pool == nil {
		return nil, nil, errors.New("MDM layering storage unavailable")
	}
	if process.MDM == nil {
		if err := layercompose.RequireLayeringSafeToDisable(ctx, pool); err != nil {
			return nil, nil, err
		}
		return nil, nil, nil
	}
	uploadLimit := adminapi.MustMDMSettingsLimitsV1().ProfileUploadBytes
	validator, err := profiles.NewValidator(int(uploadLimit)) // #nosec G115 -- the limits reader bounds ProfileUploadBytes to 16 MiB.
	if err != nil {
		return nil, nil, err
	}
	authoring := layercompose.NewAuthoring(pool, validator, nil, profileRoutingConfig(process))
	control := layercompose.NewControlWriter(pool)
	if authoring == nil || control == nil {
		return nil, nil, errors.New("MDM layering authoring unavailable")
	}
	const maximumSnapshotItems = 10_000
	correlation, err := deviceread.NewService(pool, deviceread.ProfileIdentity{
		Identifier: "app.brewmdm.enrollment",
		UUID:       uuid.NewSHA1(uuid.NameSpaceURL, []byte(process.PublicOrigin+"/mdm/profile")).String(),
	}, maximumSnapshotItems)
	if err != nil {
		return nil, nil, err
	}
	return &httpapi.MDMLayerRoutesConfig{
		Sessions: sessions, Authoring: authoring, Correlation: correlation,
		Control: control, ExpectedOrigin: process.PublicOrigin, UploadBytes: uploadLimit, PageItems: pageItems,
	}, authoring, nil
}
