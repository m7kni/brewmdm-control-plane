package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMDMDestructiveAuditAdmitsOnlyServerCombinations(t *testing.T) {
	actor, enrolment, command := uuid.New(), uuid.New(), uuid.New()
	at := time.Date(2031, 6, 1, 12, 0, 0, 0, time.UTC)
	na := DestructiveNotApplicable
	macLock := MDMDestructiveOptions{SessionKind: DestructiveSessionCredential, Platform: DestructivePlatformMacOS, Command: DestructiveCommandDeviceLock, MessageIncluded: true, PINIncluded: true, ObliterationBehavior: na, ReturnToService: na, UnlockTokenSource: na}
	macErase := MDMDestructiveOptions{SessionKind: DestructiveSessionCredential, Platform: DestructivePlatformMacOS, Command: DestructiveCommandEraseDevice, ObliterationBehavior: DestructiveDoNotObliterate, ReturnToService: na, UnlockTokenSource: na}
	iosErase := MDMDestructiveOptions{SessionKind: DestructiveSessionCredential, Platform: DestructivePlatformIOS, Command: DestructiveCommandEraseDevice, PreserveDataPlan: true, ObliterationBehavior: na, ReturnToService: DestructiveReturnToServiceAbsent, UnlockTokenSource: na}
	iosClear := MDMDestructiveOptions{SessionKind: DestructiveSessionCredential, Platform: DestructivePlatformIOS, Command: DestructiveCommandClearPasscode, ObliterationBehavior: na, ReturnToService: na, UnlockTokenSource: DestructiveUnlockTokenFromEscrow}
	iosLock := MDMDestructiveOptions{SessionKind: DestructiveSessionCredential, Platform: DestructivePlatformIOS, Command: DestructiveCommandDeviceLock, PhoneNumberIncluded: true, ObliterationBehavior: na, ReturnToService: na, UnlockTokenSource: na}
	iosRTS := iosErase
	iosRTS.ReturnToService = "ade"
	for _, kind := range []DestructiveSessionKind{DestructiveSessionCredential, DestructiveSessionOIDC, DestructiveAgentCredential} {
		for _, o := range []MDMDestructiveOptions{macLock, macErase, iosErase, iosClear, iosLock, iosRTS} {
			o.SessionKind = kind
			entry, err := NewMDMDestructiveCommandRequested(actor, enrolment, command, o, at)
			if err != nil {
				t.Fatalf("%+v refused: %v", o, err)
			}
			record, err := postgresEvent(entry)
			if err != nil || record.eventType != "mdm.destructive-command.requested" {
				t.Fatalf("record=%+v err=%v", record, err)
			}
			var data map[string]any
			if err = json.Unmarshal(record.data, &data); err != nil || len(data) != 13 || data["schemaVersion"] != float64(2) || data["sessionKind"] != string(kind) || data["commandUuid"] != command.String() || data["returnToService"] != o.ReturnToService {
				t.Fatalf("data=%s err=%v", record.data, err)
			}
		}
	}
	edit := func(o MDMDestructiveOptions, f func(*MDMDestructiveOptions)) MDMDestructiveOptions { f(&o); return o }
	for name, o := range map[string]MDMDestructiveOptions{
		"missing session kind":       edit(iosLock, func(o *MDMDestructiveOptions) { o.SessionKind = "" }),
		"unknown session kind":       edit(iosLock, func(o *MDMDestructiveOptions) { o.SessionKind = "passkey" }),
		"mac lock without PIN":       edit(macLock, func(o *MDMDestructiveOptions) { o.PINIncluded = false }),
		"mac erase obliterates":      edit(macErase, func(o *MDMDestructiveOptions) { o.ObliterationBehavior = "Always" }),
		"mac clear passcode":         edit(iosClear, func(o *MDMDestructiveOptions) { o.Platform = DestructivePlatformMacOS }),
		"mac data plan":              edit(macErase, func(o *MDMDestructiveOptions) { o.PreserveDataPlan = true }),
		"ios PIN":                    edit(iosLock, func(o *MDMDestructiveOptions) { o.PINIncluded = true }),
		"unknown return to service":  edit(iosErase, func(o *MDMDestructiveOptions) { o.ReturnToService = "enabled" }),
		"return to service on lock":  edit(iosLock, func(o *MDMDestructiveOptions) { o.ReturnToService = "ade" }),
		"return to service on mac":   edit(macErase, func(o *MDMDestructiveOptions) { o.ReturnToService = "ade" }),
		"ios clear without escrow":   edit(iosClear, func(o *MDMDestructiveOptions) { o.UnlockTokenSource = na }),
		"erase with message":         edit(iosErase, func(o *MDMDestructiveOptions) { o.MessageIncluded = true }),
		"unknown platform":           edit(iosLock, func(o *MDMDestructiveOptions) { o.Platform = "tvOS" }),
		"unknown command":            edit(iosLock, func(o *MDMDestructiveOptions) { o.Command = "RestartDevice" }),
		"lock with data plan option": edit(iosLock, func(o *MDMDestructiveOptions) { o.DisallowProximitySetup = true }),
	} {
		if _, err := NewMDMDestructiveCommandRequested(actor, enrolment, command, o, at); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("%s admitted", name)
		}
	}
	if _, err := NewMDMDestructiveCommandRequested(uuid.Nil, enrolment, command, iosLock, at); err == nil {
		t.Fatal("nil actor admitted")
	}
}
