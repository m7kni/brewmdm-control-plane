package fleetclient

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// verifyPlan checks the published v2 plan preimage, including the displayed
// before/after values. The HTTP boundary tests compare it with the production
// planner: a server checksum change must fail the client contract test.
func verifyPlan(plan fleetconfig.Plan) error {
	scope, err := fleetconfig.CanonicalJSON(plan.Scope)
	if err != nil {
		return err
	}
	h := sha256.New()
	write := func(raw []byte) { _, _ = h.Write(raw) }
	u64 := func(value uint64) { var raw [8]byte; binary.BigEndian.PutUint64(raw[:], value); write(raw[:]) }
	frame := func(raw []byte) { u64(uint64(len(raw))); write(raw) }
	text := func(value string) { frame([]byte(value)) }
	optional := func(raw []byte) {
		if raw == nil {
			write([]byte{0})
		} else {
			write([]byte{1})
			frame(raw)
		}
	}
	write([]byte("brewmdm.fleet-config.plan.v2\x00"))
	text(plan.APIVersion)
	text(plan.Instance)
	text(plan.SourceRevision)
	frame(scope)
	for _, value := range []string{plan.BundleDigest, plan.ObservedStateDigest} {
		raw, e := hex.DecodeString(value)
		if e != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != value {
			return errors.New("invalid plan digest fields")
		}
		write(raw)
	}
	text(plan.GeneratedAt)
	text(plan.ExpiresAt)
	u64(uint64(len(plan.Entries)))
	for _, entry := range plan.Entries {
		text(entry.Path)
		text(entry.Kind)
		text(entry.Key)
		text(entry.Action)
		optional(entry.Before)
		optional(entry.After)
		if entry.ObservedRevision == nil {
			write([]byte{0})
		} else {
			write([]byte{1})
			u64(*entry.ObservedRevision)
		}
		if entry.Members != nil {
			members, err := fleetconfig.CanonicalJSON(entry.Members)
			if err != nil {
				return err
			}
			frame(members)
		}
		if len(entry.Notes) > 0 {
			notes, err := fleetconfig.CanonicalJSON(entry.Notes)
			if err != nil {
				return err
			}
			frame(notes)
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != plan.PlanDigest {
		return errors.New("reviewed diff does not match plan digest")
	}
	if err := fleetconfig.ValidatePlanRemovals(plan); err != nil {
		return err
	}
	if err := fleetconfig.ValidatePlanMembers(plan); err != nil {
		return err
	}
	return fleetconfig.ValidatePlanNotes(plan)
}

// Validate verifies the saved diff, bundle and immutable plan envelope before
// rendering or applying it. It neither refreshes state nor creates a plan.
func (p ReviewedPlan) Validate() error { _, err := p.applyBody(p.Plan.PlanDigest); return err }
