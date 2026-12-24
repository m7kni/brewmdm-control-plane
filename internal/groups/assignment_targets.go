package groups

// AllMacOSDevices is the built-in include target for macOS cohort workloads.
// It is not a device_groups row and cannot collide with a group UUID. It does
// not grant enrolment or delivery authority beyond the workload's own checks.
const AllMacOSDevices = "all-macos-devices"
