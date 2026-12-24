package managedscript

import "github.com/google/uuid"

// ReadinessInput is a verified wire shape, not verified authority. The repository
// must re-resolve the active Mac session and verify its identity and bound agent
// origin in the transaction. BindingGeneration is the Mac's binding CAS value.
// InspectionID and PublicationID are set only for acknowledge; Reason only for refuse.
type ReadinessInput struct {
	AgentOrigin       string
	InstanceID        uuid.UUID
	DeviceID          uuid.UUID
	BindingGeneration uuid.UUID
	Operation         string
	InspectionID      uuid.UUID
	PublicationID     uuid.UUID
	Reason            string
}

// ReadinessResult describes committed state for the verified pair. Only an
// actionable inspection has an InspectionID. Only eligible has a PublicationID.
// A readiness result is not permission to execute a script.
type ReadinessResult struct {
	State         string
	InspectionID  uuid.UUID
	PublicationID uuid.UUID
	Reason        string
}
