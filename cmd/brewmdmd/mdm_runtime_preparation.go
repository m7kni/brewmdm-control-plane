package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
)

type mdmPreparations struct {
	credentials *ade.CredentialPreparation
	verifier    *machineinfo.Verifier
	core        *adebridge.BridgeCore
	escrow      *checkin.EscrowPreparation
}

// No material I/O, token-readiness query or resolver: the startup owner already
// resolved the static custody shared with the unrelated envelope manager.
func newMDMPreparations(process config.Config, pool *pgxpool.Pool, factory *brewcrypto.TxCipherFactory) (mdmPreparations, error) {
	var out mdmPreparations
	if process.MDM == nil {
		return out, nil
	}
	var err error
	out.credentials, err = ade.NewCredentialPreparation(pool, factory, factory.InstanceID())
	if err != nil {
		return mdmPreparations{}, err
	}
	out.verifier, err = machineinfo.NewVerifier()
	if err != nil {
		return mdmPreparations{}, err
	}
	out.core, err = adebridge.NewBridgeCore(out.credentials, out.verifier)
	if err != nil {
		return mdmPreparations{}, err
	}
	out.escrow, err = checkin.NewEscrowPreparation(pool, factory, factory.InstanceID())
	if err != nil {
		return mdmPreparations{}, err
	}
	return out, nil
}
