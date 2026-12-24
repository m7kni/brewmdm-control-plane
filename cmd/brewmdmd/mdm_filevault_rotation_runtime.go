package main

import (
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
)

// The FileVault rotation materialiser exists whenever MDM is configured, so a
// queued RotateFileVaultKey placeholder always reaches FileVault custody rather
// than the destructive default. It opens the current recovery key only while
// the escrow switch is on; with it off every rotation placeholder parks.
func newMDMFileVaultRotationMaterialiser(process config.Config, custody *brewcrypto.InstanceDEKManager) (*rotation.Materialiser, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if custody == nil {
		return nil, errors.New("MDM FileVault rotation custody unavailable")
	}
	return rotation.NewMaterialiser(custody, process.MDM.FileVaultEscrowEnabled)
}
