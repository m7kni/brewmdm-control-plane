package main

import (
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

// Compile-time contract only. No custody constructor or runtime feature is composed.
var _ appsbooks.CustodyEnvelope = (*brewcrypto.InstanceDEKManager)(nil)
