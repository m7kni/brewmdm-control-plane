package pkgcatalogue

// Why a Mac may not take a package now, or a self-service request can no longer
// be decided. The sentences are public: the API answers them as the cause.
var (
	errMacIneligible      = &ConflictError{"This Mac cannot take a package now. Check that its enrolment is active and allows app installs."}
	errItemRetired        = &ConflictError{"This catalogue item is retired."}
	errRevisionUnapproved = &ConflictError{"This package revision is not approved, or it is retired."}
	errAssignedToMac      = &ConflictError{"An assignment already delivers this item to the Mac."}
	errRouteHeldOnMac     = &ConflictError{"Another delivery route still holds this app on the Mac."}
	errNewerOnMac         = &ConflictError{"The Mac already has a newer version of this app."}
	errVersionUnreadable  = &ConflictError{"The version of this app on the Mac cannot be compared with the package."}
	errNoPackageSource    = &ConflictError{"The Mac has no address to fetch this package from. The revision has no vendor URL and this server hosts no packages."}
	errDeliveryUnderWay   = &ConflictError{"Another delivery of this app to the Mac is still in progress."}
	errMacAskOpen         = &ConflictError{"Another install or uninstall of this item is still open on the Mac."}
	errDeliveryRefused    = &ConflictError{"The server could not queue this package for the Mac. The offer or the enrolment changed."}

	errAlreadyApproved   = &ConflictError{"This request was already approved."}
	errAlreadyRejected   = &ConflictError{"This request was already rejected."}
	errNoDecisionNeeded  = &ConflictError{"This request needs no approval."}
	errRequestMacRetired = &ConflictError{"The Mac that made this request is retired."}
	errOfferWithdrawn    = &ConflictError{"The offer behind this request was withdrawn."}
	errRequestReplaced   = &ConflictError{"The Mac made a later request for this item. Decide that one."}
	errRequestEnrolment  = &ConflictError{"The Mac's enrolment changed after this request. Ask for the item again on the Mac."}
	errOfferNoLongerFits = &ConflictError{"The offer no longer covers this Mac."}
)
