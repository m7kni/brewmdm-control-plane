package command

import "slices"

// OtherErrorDomain stands for a domain that a device named and the list below
// does not hold.
const OtherErrorDomain = "other"

const hostedInstallReply = "hosted-install.reply"

// hostedInstallErrorDomains are the only domains kept from a reply to a hosted
// install. The shape of a domain is not enough there: the reply can echo the
// signed package URL, and a signature of 43 letters and digits before
// "ErrorDomain" has that shape.
//
// The MC domains are the error table of Apple's MDM Protocol Reference (2019,
// the last edition as a document). Apple's current documentation has no such
// table. The NS domains are Foundation's error domains
// (https://developer.apple.com/documentation/foundation/nsosstatuserrordomain).
// The last three are not documented: DMCSettings answers Settings commands,
// PKInstall is the macOS installer's and ASD the app download service's. They
// come from this repository's fixtures and from the logs of test Macs.
var hostedInstallErrorDomains = []string{
	"MCAPNErrorDomain", "MCCalDAVErrorDomain", "MCCardDAVErrorDomain", "MCCellularErrorDomain",
	"MCCertificateErrorDomain", "MCChaperoneErrorDomain", "MCDAErrorDomain", "MCDefaultsErrorDomain",
	"MCDeviceCapabilitiesErrorDomain", "MCDomainsErrorDomain", "MCEASErrorDomain", "MCEDUClassroomErrorDomain",
	"MCEmailErrorDomain", "MCFontErrorDomain", "MCGlobalHTTPProxyErrorDomain", "MCHTTPTransactionErrorDomain",
	"MCHomeScreenLayoutErrorDomain", "MCInstallationErrorDomain", "MCKeybagErrorDomain", "MCKeychainErrorDomain",
	"MCLDAPErrorDomain", "MCMDMErrorDomain", "MCNetworkUsageRulesErrorDomain", "MCNotificationSettingsErrorDomain",
	"MCOSXServerErrorDomain", "MCOTAProfilesErrorDomain", "MCPasscodeErrorDomain", "MCPayloadErrorDomain",
	"MCProfileErrorDomain", "MCProvisioningProfileErrorDomain", "MCRestrictionsErrorDomain", "MCSCEPErrorDomain",
	"MCSSOErrorDomain", "MCSettingsErrorDomain", "MCSharedDeviceConfigurationErrorDomain", "MCSingleAppErrorDomain",
	"MCStoreErrorDomain", "MCSubCalErrorDomain", "MCTunnelErrorDomain", "MCVPNErrorDomain", "MCWebClipErrorDomain",
	"MCWebContentFilterErrorDomain", "MCWiFiErrorDomain",
	"NSCocoaErrorDomain", "NSMachErrorDomain", "NSOSStatusErrorDomain", "NSPOSIXErrorDomain", "NSURLErrorDomain",
	"ASDErrorDomain", "DMCSettingsErrorDomain", "PKInstallErrorDomain",
}

// HostedInstallErrorDomains lists every domain that a failed hosted install can
// show, OtherErrorDomain included.
func HostedInstallErrorDomains() []string {
	return append(slices.Clone(hostedInstallErrorDomains), OtherErrorDomain)
}

// hosted is the same error with no word of the device's own in its domain.
func (e deviceError) hosted() deviceError {
	e.domain = nil
	if e.named != nil {
		domain := OtherErrorDomain
		if slices.Contains(hostedInstallErrorDomains, *e.named) {
			domain = *e.named
		}
		e.domain = &domain
	}
	return e
}

// isHostedInstallReply reports whether a stored result is what redaction left of
// a reply to a hosted install.
func isHostedInstallReply(parsed map[string]any) bool {
	marks, _ := parsed["BrewMDMRedacted"].([]any)
	return slices.Contains(marks, any(hostedInstallReply))
}
