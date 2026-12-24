package schema

import "slices"

const BatteryShipModeStatus = "device.power.battery-ship-mode"

// ValidBatteryShipMode accepts the exact states in Apple's status item.
func ValidBatteryShipMode(value string) bool { return slices.Contains(batteryShipModeStates, value) }
