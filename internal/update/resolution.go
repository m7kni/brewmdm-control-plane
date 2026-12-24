package update

// SignedManifest is opaque verified manifest material. Resolution never
// creates, signs, or mutates it.
type SignedManifest []byte

// RingManifests holds the distinct signed manifest for each rollout ring.
type RingManifests struct {
	Canary SignedManifest
	Early  SignedManifest
	Broad  SignedManifest
}

func (manifests RingManifests) manifest(ring Ring) (SignedManifest, bool) {
	switch ring {
	case RingCanary:
		return manifests.Canary, true
	case RingEarly:
		return manifests.Early, true
	case RingBroad:
		return manifests.Broad, true
	default:
		return nil, false
	}
}

// AssignmentInput contains all state required to resolve an update without a
// clock, persistence, or network dependency.
type AssignmentInput struct {
	Rollout               Rollout
	DeviceRing            Ring
	DeviceVariant         Variant
	ReleaseVariant        Variant
	CurrentVersion        string
	ReleaseVersion        string
	Manifests             RingManifests
	UnresolvedAssignments uint64
	Limits                Limits
}

// Assignment is an update offer for exactly one device ring.
type Assignment struct {
	Manifest         SignedManifest
	PollAfterSeconds uint64
}

// ResolveAssignment returns the active device ring's exact manifest when it
// can be safely staged under the supplied protocol limits.
func ResolveAssignment(input AssignmentInput) (Assignment, bool, error) {
	if !validRollout(input.Rollout) || !input.DeviceVariant.Valid() || !input.ReleaseVariant.Valid() {
		return Assignment{}, false, ErrInvalidRollout
	}
	state, knownRing := input.Rollout.Rings.state(input.DeviceRing)
	if !knownRing || state != StateActive || input.DeviceVariant != input.ReleaseVariant || input.CurrentVersion == input.ReleaseVersion || input.UnresolvedAssignments >= input.Limits.MaximumConcurrentStagingPerRing {
		return Assignment{}, false, nil
	}
	manifest, _ := input.Manifests.manifest(input.DeviceRing)
	return Assignment{
		Manifest:         append(SignedManifest(nil), manifest...),
		PollAfterSeconds: input.Limits.AssignmentPollIntervalFloorSeconds,
	}, true, nil
}
