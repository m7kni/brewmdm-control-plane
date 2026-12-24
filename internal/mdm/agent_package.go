package mdm

import "errors"

// ErrAgentPackagePredecessor means the reserved predecessor is not bound to
// the exact configuration and activation pair the delivery owns.
var ErrAgentPackagePredecessor = errors.New("agent package predecessor binding is inconsistent")
