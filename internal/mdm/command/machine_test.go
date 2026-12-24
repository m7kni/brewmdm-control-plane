package command

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func historyStatuses(entries []HistoryEntry) []string {
	statuses := make([]string, len(entries))
	for i, entry := range entries {
		statuses[i] = entry.Status
	}
	return statuses
}

func TestMachineReportAndNextImmutableNonLiveStates(t *testing.T) {
	baseNow := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)

	newTestMachine := func() (*Machine, *time.Time, uuid.UUID) {
		now := baseNow
		enrol := uuid.New()
		return NewMachine(func() time.Time { return now }), &now, enrol
	}

	enqueueAndFetch := func(t *testing.T, machine *Machine, now time.Time, enrol uuid.UUID, cmdUUID string) {
		t.Helper()
		if err := machine.Enqueue(QueueCommand{
			EnrolmentID: enrol,
			UUID:        cmdUUID,
			RequestType: "DeviceInformation",
			Raw:         []byte(cmdUUID),
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("Enqueue(%s): %v", cmdUUID, err)
		}
		reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmdUUID {
			t.Fatalf("fetch %s = (%#v, %v), want %s", cmdUUID, reply, err, cmdUUID)
		}
	}

	for _, tc := range []struct {
		name        string
		setup       func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string)
		wantState   State
		lateStatus  string
		wantHistory []string
		wantEndSess bool
	}{
		{
			name: "acknowledged_ignores_late_NotNow",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: cmdUUID, Status: "Acknowledged"}); err != nil {
					t.Fatalf("ack: %v", err)
				}
			},
			wantState:   StateAcknowledged,
			lateStatus:  "NotNow",
			wantHistory: []string{"Acknowledged", "NotNow"},
			wantEndSess: true,
		},
		{
			name: "acknowledged_ignores_late_Error",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: cmdUUID, Status: "Acknowledged"}); err != nil {
					t.Fatalf("ack: %v", err)
				}
			},
			wantState:   StateAcknowledged,
			lateStatus:  "Error",
			wantHistory: []string{"Acknowledged", "Error"},
		},
		{
			name: "acknowledged_ignores_late_CommandFormatError",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: cmdUUID, Status: "Acknowledged"}); err != nil {
					t.Fatalf("ack: %v", err)
				}
			},
			wantState:   StateAcknowledged,
			lateStatus:  "CommandFormatError",
			wantHistory: []string{"Acknowledged", "CommandFormatError"},
		},
		{
			name: "failed_ignores_late_NotNow",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: cmdUUID, Status: "Error"}); err != nil {
					t.Fatalf("error: %v", err)
				}
			},
			wantState:   StateFailed,
			lateStatus:  "NotNow",
			wantHistory: []string{"Error", "NotNow"},
			wantEndSess: true,
		},
		{
			name: "failed_ignores_late_Acknowledged",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: cmdUUID, Status: "Error"}); err != nil {
					t.Fatalf("error: %v", err)
				}
			},
			wantState:   StateFailed,
			lateStatus:  "Acknowledged",
			wantHistory: []string{"Error", "Acknowledged"},
		},
		{
			name: "parked_ignores_late_NotNow",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				*now = now.Add(2 * time.Hour)
				if alarms := machine.ParkExpired(); len(alarms) != 1 {
					t.Fatalf("ParkExpired = %#v, want 1 alarm", alarms)
				}
			},
			wantState:   StateParked,
			lateStatus:  "NotNow",
			wantHistory: []string{"NotNow"},
			wantEndSess: true,
		},
		{
			name: "parked_ignores_late_Acknowledged",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				*now = now.Add(2 * time.Hour)
				if alarms := machine.ParkExpired(); len(alarms) != 1 {
					t.Fatalf("ParkExpired = %#v, want 1 alarm", alarms)
				}
			},
			wantState:   StateParked,
			lateStatus:  "Acknowledged",
			wantHistory: []string{"Acknowledged"},
		},
		{
			name: "parked_ignores_late_Error",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				*now = now.Add(2 * time.Hour)
				if alarms := machine.ParkExpired(); len(alarms) != 1 {
					t.Fatalf("ParkExpired = %#v, want 1 alarm", alarms)
				}
			},
			wantState:   StateParked,
			lateStatus:  "Error",
			wantHistory: []string{"Error"},
		},
		{
			name: "parked_ignores_late_CommandFormatError",
			setup: func(t *testing.T, machine *Machine, now *time.Time, enrol uuid.UUID, cmdUUID string) {
				enqueueAndFetch(t, machine, *now, enrol, cmdUUID)
				*now = now.Add(2 * time.Hour)
				if alarms := machine.ParkExpired(); len(alarms) != 1 {
					t.Fatalf("ParkExpired = %#v, want 1 alarm", alarms)
				}
			},
			wantState:   StateParked,
			lateStatus:  "CommandFormatError",
			wantHistory: []string{"CommandFormatError"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			machine, now, enrol := newTestMachine()
			const cmdUUID = "cmd-1"
			tc.setup(t, machine, now, enrol, cmdUUID)
			alarmsBefore := len(machine.Alarms())

			reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: cmdUUID, Status: tc.lateStatus})
			if err != nil {
				t.Fatalf("late ReportAndNext(%s): %v", tc.lateStatus, err)
			}
			if reply.EndSession != tc.wantEndSess || reply.Command != nil || len(reply.Body) != 0 {
				t.Fatalf("late reply = %#v, want EndSession=%t Command=nil Body=[]", reply, tc.wantEndSess)
			}
			snap, ok := machine.Command(cmdUUID)
			if !ok || snap.State != tc.wantState {
				t.Fatalf("state after late %s = %q (ok=%t), want %q", tc.lateStatus, snap.State, ok, tc.wantState)
			}
			gotHistory := historyStatuses(machine.History(cmdUUID))
			if !slices.Equal(gotHistory, tc.wantHistory) {
				t.Fatalf("history = %v, want %v", gotHistory, tc.wantHistory)
			}

			// A subsequent Idle poll must not re-offer the non-live command or raise duplicate alarms.
			idleReply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
			if err != nil || idleReply.EndSession || idleReply.Command != nil || len(idleReply.Body) != 0 {
				t.Fatalf("subsequent Idle poll = (%#v, %v), want empty reply", idleReply, err)
			}
			if gotAlarms := len(machine.Alarms()); gotAlarms != alarmsBefore {
				t.Fatalf("alarm count = %d, want %d", gotAlarms, alarmsBefore)
			}
		})
	}

	// Cancelled commands short-circuit with zero-byte EndSession and keep both
	// state and history untouched, matching PostgresQueue.reportAndNext.
	for _, lateStatus := range []string{"NotNow", "Acknowledged", "Error", "CommandFormatError", "Idle"} {
		t.Run("cancelled_ignores_late_"+lateStatus, func(t *testing.T) {
			machine, now, enrol := newTestMachine()
			if err := machine.Enqueue(QueueCommand{
				EnrolmentID: enrol,
				UUID:        "cmd-cancelled",
				RequestType: "DeviceInformation",
				Raw:         []byte("cancelled"),
				ExpiresAt:   now.Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
			if err := machine.Enqueue(QueueCommand{
				EnrolmentID: enrol,
				UUID:        "cmd-next",
				RequestType: "DeviceInformation",
				Raw:         []byte("next"),
				ExpiresAt:   now.Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
			machine.commands["cmd-cancelled"].State = StateCancelled

			reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: "cmd-cancelled", Status: lateStatus})
			if err != nil {
				t.Fatalf("late ReportAndNext(%s) on cancelled: %v", lateStatus, err)
			}
			if !reply.EndSession || reply.Command != nil || len(reply.Body) != 0 {
				t.Fatalf("cancelled reply = %#v, want zero-byte EndSession", reply)
			}
			snap, ok := machine.Command("cmd-cancelled")
			if !ok || snap.State != StateCancelled {
				t.Fatalf("cancelled state = %q (ok=%t), want %q", snap.State, ok, StateCancelled)
			}
			if gotHistory := machine.History("cmd-cancelled"); len(gotHistory) != 0 {
				t.Fatalf("cancelled history = %#v, want empty", gotHistory)
			}
			nextSnap, ok := machine.Command("cmd-next")
			if !ok || nextSnap.State != StateQueued || nextSnap.Attempts != 0 {
				t.Fatalf("following queued command mutated: %#v (ok=%t)", nextSnap, ok)
			}
		})
	}

	// Positive controls: live states continue to follow RequeueMDMCommandNotNow
	// (only in_flight -> queued) and MarkMDMCommandTerminal (queued or in_flight -> terminal).
	t.Run("in_flight_NotNow_requeues_and_redelivers", func(t *testing.T) {
		machine, now, enrol := newTestMachine()
		enqueueAndFetch(t, machine, *now, enrol, "cmd-live")

		reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: "cmd-live", Status: "NotNow"})
		if err != nil || !reply.EndSession || reply.Command != nil || len(reply.Body) != 0 {
			t.Fatalf("NotNow reply = (%#v, %v), want zero-byte EndSession", reply, err)
		}
		snap, ok := machine.Command("cmd-live")
		if !ok || snap.State != StateQueued || snap.Attempts != 1 {
			t.Fatalf("after NotNow = %#v (ok=%t), want queued attempts=1", snap, ok)
		}
		redeliver, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil || redeliver.Command == nil || redeliver.Command.UUID != "cmd-live" {
			t.Fatalf("redeliver = (%#v, %v), want cmd-live", redeliver, err)
		}
		snap, ok = machine.Command("cmd-live")
		if !ok || snap.State != StateInFlight || snap.Attempts != 2 {
			t.Fatalf("after redeliver = %#v (ok=%t), want in_flight attempts=2", snap, ok)
		}
	})

	t.Run("queued_transitions_match_sql_guards", func(t *testing.T) {
		for _, tc := range []struct {
			status      string
			wantState   State
			wantEndSess bool
		}{
			{status: "NotNow", wantState: StateQueued, wantEndSess: true},
			{status: "Acknowledged", wantState: StateAcknowledged},
			{status: "Error", wantState: StateFailed},
			{status: "CommandFormatError", wantState: StateFailed},
		} {
			t.Run(tc.status, func(t *testing.T) {
				machine, now, enrol := newTestMachine()
				if err := machine.Enqueue(QueueCommand{
					EnrolmentID: enrol,
					UUID:        "cmd-queued",
					RequestType: "DeviceInformation",
					Raw:         []byte("queued"),
					ExpiresAt:   now.Add(time.Hour),
				}); err != nil {
					t.Fatal(err)
				}
				reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: "cmd-queued", Status: tc.status})
				if err != nil {
					t.Fatalf("ReportAndNext(%s): %v", tc.status, err)
				}
				if reply.EndSession != tc.wantEndSess {
					t.Fatalf("EndSession = %t, want %t", reply.EndSession, tc.wantEndSess)
				}
				snap, ok := machine.Command("cmd-queued")
				if !ok || snap.State != tc.wantState {
					t.Fatalf("state = %q (ok=%t), want %q", snap.State, ok, tc.wantState)
				}
			})
		}
	})
}

func TestMachineNextForSkipsCancelledCommands(t *testing.T) {
	baseNow := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)

	t.Run("skips_cancelled_priority_command_and_offers_next_queued", func(t *testing.T) {
		now := baseNow
		enrol := uuid.New()
		machine := NewMachine(func() time.Time { return now })

		if err := machine.Enqueue(QueueCommand{
			EnrolmentID: enrol,
			UUID:        "cancelled-erase",
			RequestType: "EraseDevice",
			Raw:         []byte("erase"),
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		if err := machine.Enqueue(QueueCommand{
			EnrolmentID: enrol,
			UUID:        "live-info",
			RequestType: "DeviceInformation",
			Raw:         []byte("info"),
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		machine.commands["cancelled-erase"].State = StateCancelled

		reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil {
			t.Fatalf("Idle poll: %v", err)
		}
		if reply.EndSession || reply.Command == nil || reply.Command.UUID != "live-info" {
			t.Fatalf("Idle poll = %#v, want live-info", reply)
		}
		cancelled, ok := machine.Command("cancelled-erase")
		if !ok || cancelled.State != StateCancelled || cancelled.Attempts != 0 {
			t.Fatalf("cancelled command = %#v (ok=%t), want cancelled attempts=0", cancelled, ok)
		}
		live, ok := machine.Command("live-info")
		if !ok || live.State != StateInFlight || live.Attempts != 1 {
			t.Fatalf("live command = %#v (ok=%t), want in_flight attempts=1", live, ok)
		}
		if alarms := machine.Alarms(); len(alarms) != 0 {
			t.Fatalf("unexpected alarms = %#v", alarms)
		}
	})

	t.Run("returns_empty_reply_when_only_cancelled_command_present", func(t *testing.T) {
		now := baseNow
		enrol := uuid.New()
		machine := NewMachine(func() time.Time { return now })

		if err := machine.Enqueue(QueueCommand{
			EnrolmentID: enrol,
			UUID:        "cancelled-only",
			RequestType: "DeviceInformation",
			Raw:         []byte("only"),
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		machine.commands["cancelled-only"].State = StateCancelled

		reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil {
			t.Fatalf("Idle poll: %v", err)
		}
		if reply.EndSession || reply.Command != nil || len(reply.Body) != 0 {
			t.Fatalf("Idle poll = %#v, want empty reply", reply)
		}
		snap, ok := machine.Command("cancelled-only")
		if !ok || snap.State != StateCancelled || snap.Attempts != 0 {
			t.Fatalf("cancelled command = %#v (ok=%t), want cancelled attempts=0", snap, ok)
		}
	})

	t.Run("expired_cancelled_command_is_skipped_without_parking_or_alarm", func(t *testing.T) {
		now := baseNow
		enrol := uuid.New()
		machine := NewMachine(func() time.Time { return now })

		if err := machine.Enqueue(QueueCommand{
			EnrolmentID: enrol,
			UUID:        "cancelled-expired",
			RequestType: "DeviceInformation",
			Raw:         []byte("expired"),
			ExpiresAt:   now.Add(time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		if err := machine.Enqueue(QueueCommand{
			EnrolmentID: enrol,
			UUID:        "live-after",
			RequestType: "DeviceInformation",
			Raw:         []byte("live"),
			ExpiresAt:   now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		machine.commands["cancelled-expired"].State = StateCancelled
		now = now.Add(2 * time.Minute)

		reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil {
			t.Fatalf("Idle poll: %v", err)
		}
		if reply.EndSession || reply.Command == nil || reply.Command.UUID != "live-after" {
			t.Fatalf("Idle poll = %#v, want live-after", reply)
		}
		cancelled, ok := machine.Command("cancelled-expired")
		if !ok || cancelled.State != StateCancelled || cancelled.Attempts != 0 {
			t.Fatalf("expired cancelled command = %#v (ok=%t), want cancelled attempts=0", cancelled, ok)
		}
		if alarms := machine.Alarms(); len(alarms) != 0 {
			t.Fatalf("expired cancelled command raised alarms = %#v, want none", alarms)
		}
	})

	t.Run("cancelled_DisableLostMode_does_not_hold_EnableLostMode", func(t *testing.T) {
		now := baseNow
		enrol := uuid.New()
		machine := NewMachine(func() time.Time { return now })

		for _, item := range []struct {
			id   string
			kind string
		}{
			{"disable-cancelled", "DisableLostMode"},
			{"ordinary", "DeviceInformation"},
			{"enable-priority", "EnableLostMode"},
		} {
			if err := machine.Enqueue(QueueCommand{
				EnrolmentID: enrol,
				UUID:        item.id,
				RequestType: item.kind,
				Raw:         []byte(item.id),
				ExpiresAt:   now.Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
		}
		machine.commands["disable-cancelled"].State = StateCancelled

		reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil {
			t.Fatalf("Idle poll: %v", err)
		}
		if reply.EndSession || reply.Command == nil || reply.Command.UUID != "enable-priority" {
			t.Fatalf("Idle poll = %#v, want enable-priority", reply)
		}
		cancelled, ok := machine.Command("disable-cancelled")
		if !ok || cancelled.State != StateCancelled || cancelled.Attempts != 0 {
			t.Fatalf("cancelled DisableLostMode = %#v (ok=%t), want cancelled attempts=0", cancelled, ok)
		}
	})
}
