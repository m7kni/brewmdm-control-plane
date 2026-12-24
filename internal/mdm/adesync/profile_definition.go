package adesync

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"

// OffersAutoAdvance reports whether this target has Apple's ADE auto-advance keys.
// The console serves Mac, iPhone and iPad definitions, not Apple TV definitions.
func (t Target) OffersAutoAdvance() bool { return t.Platform == "macos" && t.Major >= 11 }

// AcceptsProfileDefinition checks the target-dependent fields of a definition.
// The enrolment URL is supplied and checked separately by the serving instance.
func (t Target) AcceptsProfileDefinition(p ade.ProfileDefinition) bool { return profileValid(t, p) }
