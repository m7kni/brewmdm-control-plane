package nodes

import "context"

// SetStateForTest puts a registry in a state without a database write, so a
// test can ask a serving node about a session it could not have written on.
func SetStateForTest(registry *Registry, state State) { registry.setState(state, "") }

// The lease statements, so a test can put two nodes' requests in an exact
// order against one database.
func AcquireLeaseForTest(ctx context.Context, lease *Lease) (int64, bool, error) {
	return lease.store.acquire(ctx)
}

func RenewLeaseForTest(ctx context.Context, lease *Lease, generation int64) (bool, error) {
	return lease.store.renew(ctx, generation)
}

func ReleaseLeaseForTest(ctx context.Context, lease *Lease, generation int64) error {
	return lease.store.release(ctx, generation)
}

func RemoveStaleNodesForTest(ctx context.Context, lease *Lease) error {
	return lease.store.removeStaleNodes(ctx)
}
