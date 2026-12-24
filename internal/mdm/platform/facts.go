// Package platform classifies only the supported Apple hardware families.
package platform

import "regexp"

// The persisted platform discriminators.
const (
	MacOS    = "macos"
	IOS      = "ios"
	TVOS     = "tvos"
	WatchOS  = "watchos"
	VisionOS = "visionos"
)

// The canonical model families. Apple TV, Apple Watch and Apple Vision are the
// names Apple Business uses; their hardware identifiers spell them differently.
const (
	FamilyMac    = "Mac"
	FamilyIPhone = "iPhone"
	FamilyIPad   = "iPad"
	FamilyTV     = "Apple TV"
	FamilyWatch  = "Apple Watch"
	FamilyVision = "Apple Vision"
)

var mac = regexp.MustCompile(`^(Mac|MacBook|MacBookAir|MacBookPro|Macmini|MacPro|MacStudio|iMac|iMacPro|VirtualMac|Xserve)[0-9]+,[0-9]+$`)
var phone = regexp.MustCompile(`^iPhone[0-9]+,[0-9]+$`)
var pad = regexp.MustCompile(`^iPad[0-9]+,[0-9]+$`)
var tv = regexp.MustCompile(`^AppleTV[0-9]+,[0-9]+$`)
var watch = regexp.MustCompile(`^Watch[0-9]+,[0-9]+$`)
var vision = regexp.MustCompile(`^RealityDevice[0-9]+,[0-9]+$`)

// classifyIdentifier names the platform and family of one hardware identifier.
func classifyIdentifier(identifier string) (platform, modelFamily string, ok bool) {
	switch {
	case mac.MatchString(identifier):
		return MacOS, FamilyMac, true
	case phone.MatchString(identifier):
		return IOS, FamilyIPhone, true
	case pad.MatchString(identifier):
		return IOS, FamilyIPad, true
	case tv.MatchString(identifier):
		return TVOS, FamilyTV, true
	case watch.MatchString(identifier):
		return WatchOS, FamilyWatch, true
	case vision.MatchString(identifier):
		return VisionOS, FamilyVision, true
	default:
		return "", "", false
	}
}

// ClassifyProduct prefers ProductName. Model is only a legacy Mac fallback;
// a present but unknown product cannot be made valid by that fallback.
func ClassifyProduct(productName, macModelFallback string) (platform, modelFamily, modelIdentifier string, ok bool) {
	identifier := productName
	if identifier == "" {
		identifier = macModelFallback
		if len(identifier) > 255 || !mac.MatchString(identifier) {
			return "", "", "", false
		}
	}
	if len(identifier) > 255 {
		return "", "", "", false
	}
	platform, modelFamily, ok = classifyIdentifier(identifier)
	if !ok {
		return "", "", "", false
	}
	// Recognizable hardware identifiers in both fields must agree. Apple's
	// marketing Model values are not hardware identifiers and are not compared.
	if productName != "" && macModelFallback != "" && len(macModelFallback) <= 255 && macModelFallback != productName {
		if _, _, hardware := classifyIdentifier(macModelFallback); hardware {
			return "", "", "", false
		}
	}
	return platform, modelFamily, identifier, true
}

// ClassifyModelFamily accepts only canonical primary-schema families and, for
// Apple TV, Apple Watch and Apple Vision, the other spellings of the same
// family: Apple publishes no closed list of device.model.family values, so the
// device class and marketing spellings are the same identity, never another.
func ClassifyModelFamily(modelFamily string) (platform, canonicalFamily string, ok bool) {
	switch modelFamily {
	case FamilyMac:
		return MacOS, FamilyMac, true
	case FamilyIPhone, FamilyIPad:
		return IOS, modelFamily, true
	case FamilyTV, "AppleTV":
		return TVOS, FamilyTV, true
	case FamilyWatch, "Watch":
		return WatchOS, FamilyWatch, true
	case FamilyVision, "Apple Vision Pro", "Vision", "RealityDevice":
		return VisionOS, FamilyVision, true
	default:
		return "", "", false
	}
}

// OperatingSystem is the generated Apple schema's name for a platform's
// operating system, empty for an unknown platform.
func OperatingSystem(platform string) string {
	switch platform {
	case MacOS:
		return "macOS"
	case IOS:
		return "iOS"
	case TVOS:
		return "tvOS"
	case WatchOS:
		return "watchOS"
	case VisionOS:
		return "visionOS"
	default:
		return ""
	}
}

// Known reports whether platform is one the server derives a target for.
func Known(platform string) bool { return OperatingSystem(platform) != "" }

// Mobile reports a known platform other than the Mac: the devices whose app,
// passcode and information replies use Apple's mobile response shape.
func Mobile(platform string) bool { return Known(platform) && platform != MacOS }

// ReportedOperatingSystem reports whether value is an operating-system name a
// supported device may report. An iPad reports iPadOS.
func ReportedOperatingSystem(value string) bool {
	switch value {
	case "macOS", "iOS", "iPadOS", "tvOS", "watchOS", "visionOS":
		return true
	default:
		return false
	}
}
