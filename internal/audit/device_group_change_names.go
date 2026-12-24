package audit

// DeviceGroupCreated is a new device group, and DeviceGroupUpdated a change to
// its name, description, members or priority. The group is the subject.
const (
	DeviceGroupCreated FoundationEventName = "device-group.created"
	DeviceGroupUpdated FoundationEventName = "device-group.updated"
)
