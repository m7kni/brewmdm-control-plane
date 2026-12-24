package command

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"pgregory.net/rapid"
)

func describeOffered(reply Reply) string {
	if reply.Command == nil {
		return "no command"
	}
	return reply.Command.RequestType + " " + reply.Command.UUID
}

type modelCommand struct {
	enrolment uuid.UUID
	uuid      string
	kind      string
	expiresAt time.Time
	order     uint64
	state     State
	attempts  int
	history   []string
}

func isPriorityKind(kind string) bool {
	return slices.Contains(priorityRequestTypes, kind)
}

func modelHasPriority(cmd *modelCommand, all []*modelCommand, now time.Time) bool {
	if !isPriorityKind(cmd.kind) {
		return false
	}
	if cmd.kind != "EnableLostMode" {
		return true
	}
	for _, other := range all {
		if other.enrolment != cmd.enrolment {
			continue
		}
		live := (other.state == StateQueued || other.state == StateInFlight) && other.expiresAt.After(now)
		if live && other.kind == "DisableLostMode" && other.order < cmd.order {
			return false
		}
	}
	return true
}

// expectedNext mirrors the FIFO + in-flight + priority + Lost Mode preemption
// contract for an enrolment at now, without sharing Machine's implementation.
func expectedNext(enrol uuid.UUID, all []*modelCommand, now time.Time) *modelCommand {
	var inFlight []*modelCommand
	var priority []*modelCommand
	var ordinary []*modelCommand
	for _, c := range all {
		if c.enrolment != enrol {
			continue
		}
		if c.state != StateQueued && c.state != StateInFlight {
			continue
		}
		if !c.expiresAt.After(now) {
			continue
		}
		switch {
		case c.state == StateInFlight:
			inFlight = append(inFlight, c)
		case modelHasPriority(c, all, now):
			priority = append(priority, c)
		default:
			ordinary = append(ordinary, c)
		}
	}
	if len(inFlight) > 1 {
		panic(fmt.Sprintf("model invariant violated: %d in-flight commands", len(inFlight)))
	}
	if len(inFlight) == 1 {
		return inFlight[0]
	}
	if len(priority) > 0 {
		return priority[0]
	}
	if len(ordinary) > 0 {
		return ordinary[0]
	}
	return nil
}

func TestPropertyMachineStateMachineInvariants(t *testing.T) {
	allKinds := []string{
		"DeviceInformation",
		"SecurityInfo",
		"InstalledApplicationList",
		"DeviceLocation",
		"PlayLostModeSound",
		"DisableLostMode",
		"EnableLostMode",
		"DeviceLock",
		"EraseDevice",
	}

	rapid.Check(t, func(rt *rapid.T) {
		now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
		machine := NewMachine(func() time.Time { return now })
		enrols := []uuid.UUID{
			uuid.MustParse("11111111-1111-4111-8111-111111111111"),
			uuid.MustParse("22222222-2222-4222-8222-222222222222"),
		}

		var model []*modelCommand
		byUUID := map[string]*modelCommand{}
		var nextSeq uint64
		var expectedAlarms int

		checkInvariants := func() {
			for _, enrol := range enrols {
				inFlightCount := 0
				for _, mc := range model {
					snap, ok := machine.Command(mc.uuid)
					if !ok {
						rt.Fatalf("command %s disappeared from machine", mc.uuid)
					}
					if snap.State != mc.state || snap.Attempts != mc.attempts {
						rt.Fatalf("command %s state=%s attempts=%d, model state=%s attempts=%d", mc.uuid, snap.State, snap.Attempts, mc.state, mc.attempts)
					}
					if mc.enrolment == enrol && snap.State == StateInFlight {
						inFlightCount++
					}
					gotHist := machine.History(mc.uuid)
					if len(gotHist) != len(mc.history) {
						rt.Fatalf("command %s history len=%d, want %d", mc.uuid, len(gotHist), len(mc.history))
					}
					seen := map[string]bool{}
					for i, entry := range gotHist {
						if entry.Status != mc.history[i] {
							rt.Fatalf("command %s history[%d]=%q, want %q", mc.uuid, i, entry.Status, mc.history[i])
						}
						if seen[entry.Status] {
							rt.Fatalf("command %s duplicate history status %q", mc.uuid, entry.Status)
						}
						seen[entry.Status] = true
					}
				}
				if inFlightCount > 1 {
					rt.Fatalf("enrolment %s has %d in-flight commands", enrol, inFlightCount)
				}
			}
			alarms := machine.Alarms()
			if len(alarms) != expectedAlarms {
				rt.Fatalf("alarm count = %d, want %d", len(alarms), expectedAlarms)
			}
		}

		parkExpectedInModel := func(enrol uuid.UUID, upToOrder uint64, allEnrols bool) int {
			newlyParked := 0
			for _, mc := range model {
				if !allEnrols && mc.enrolment != enrol {
					continue
				}
				if !allEnrols && mc.order > upToOrder {
					continue
				}
				if (mc.state == StateQueued || mc.state == StateInFlight) && !mc.expiresAt.After(now) {
					mc.state = StateParked
					newlyParked++
				}
			}
			expectedAlarms += newlyParked
			return newlyParked
		}

		rt.Repeat(map[string]func(*rapid.T){
			"enqueue": func(rt *rapid.T) {
				enrol := rapid.SampledFrom(enrols).Draw(rt, "enrol")
				kind := rapid.SampledFrom(allKinds).Draw(rt, "kind")
				ttl := time.Duration(rapid.IntRange(-120, 600).Draw(rt, "ttlMinutes")) * time.Minute
				nextSeq++
				id := fmt.Sprintf("cmd-%d", nextSeq)
				expiresAt := now.Add(ttl)

				if err := machine.Enqueue(QueueCommand{
					EnrolmentID: enrol,
					UUID:        id,
					RequestType: kind,
					Raw:         []byte(id),
					ExpiresAt:   expiresAt,
				}); err != nil {
					rt.Fatalf("Enqueue(%s) unexpected error: %v", id, err)
				}
				// Duplicate UUID must always fail without perturbing queue state.
				if err := machine.Enqueue(QueueCommand{
					EnrolmentID: enrol,
					UUID:        id,
					RequestType: kind,
					Raw:         []byte("dup"),
					ExpiresAt:   expiresAt,
				}); !errors.Is(err, ErrInvalidCommand) {
					rt.Fatalf("duplicate Enqueue(%s) err = %v, want ErrInvalidCommand", id, err)
				}
				mc := &modelCommand{enrolment: enrol, uuid: id, kind: kind, expiresAt: expiresAt, order: nextSeq, state: StateQueued}
				model = append(model, mc)
				byUUID[id] = mc
				checkInvariants()
			},
			"pollIdle": func(rt *rapid.T) {
				enrol := rapid.SampledFrom(enrols).Draw(rt, "enrol")
				want := expectedNext(enrol, model, now)
				reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
				if err != nil {
					rt.Fatalf("Idle poll err: %v", err)
				}
				if reply.EndSession {
					rt.Fatalf("Idle poll unexpectedly ended session")
				}
				if want == nil {
					parkExpectedInModel(enrol, ^uint64(0), false)
					if reply.Command != nil || len(reply.Body) != 0 {
						rt.Fatalf("Idle poll offered %#v, want empty reply", reply)
					}
				} else {
					// Machine parks any expired live commands visited in priority/FIFO order up to want.
					for _, mc := range model {
						if mc.enrolment == enrol && (mc.state == StateQueued || mc.state == StateInFlight) && !mc.expiresAt.After(now) {
							// An expired command is evaluated before or at want only if it sorted ahead of want.
							if snap, ok := machine.Command(mc.uuid); ok && snap.State == StateParked {
								mc.state = StateParked
								expectedAlarms++
							}
						}
					}
					if reply.Command == nil || reply.Command.UUID != want.uuid {
						rt.Fatalf("Idle poll offered %s, want %s", describeOffered(reply), want.uuid)
					}
					if want.state == StateQueued {
						want.state = StateInFlight
						want.attempts++
					}
				}
				checkInvariants()
			},
			"reportStatus": func(rt *rapid.T) {
				enrol := rapid.SampledFrom(enrols).Draw(rt, "enrol")
				var candidates []*modelCommand
				for _, mc := range model {
					if mc.enrolment == enrol {
						candidates = append(candidates, mc)
					}
				}
				if len(candidates) == 0 {
					rt.Skip("no commands for enrolment")
				}
				target := rapid.SampledFrom(candidates).Draw(rt, "target")
				status := rapid.SampledFrom([]string{"NotNow", "Acknowledged", "Error", "CommandFormatError", "Idle"}).Draw(rt, "status")
				if !slices.Contains(target.history, status) {
					target.history = append(target.history, status)
				}
				if status == "NotNow" {
					if target.state == StateInFlight {
						target.state = StateQueued
					}
					reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: target.uuid, Status: status})
					if err != nil {
						rt.Fatalf("NotNow err: %v", err)
					}
					if !reply.EndSession || reply.Command != nil || len(reply.Body) != 0 {
						rt.Fatalf("NotNow reply = %#v, want zero-byte EndSession", reply)
					}
					checkInvariants()
					return
				}
				if target.state == StateQueued || target.state == StateInFlight {
					switch status {
					case "Acknowledged":
						target.state = StateAcknowledged
					case "Error", "CommandFormatError":
						target.state = StateFailed
					}
				}
				want := expectedNext(enrol, model, now)
				reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: target.uuid, Status: status})
				if err != nil {
					rt.Fatalf("ReportAndNext(%s) err: %v", status, err)
				}
				for _, mc := range model {
					if mc.enrolment == enrol && (mc.state == StateQueued || mc.state == StateInFlight) && !mc.expiresAt.After(now) {
						if snap, ok := machine.Command(mc.uuid); ok && snap.State == StateParked {
							mc.state = StateParked
							expectedAlarms++
						}
					}
				}
				if want == nil {
					if reply.Command != nil {
						rt.Fatalf("after %s offered %s, want empty", status, describeOffered(reply))
					}
				} else {
					if reply.Command == nil || reply.Command.UUID != want.uuid {
						rt.Fatalf("after %s offered %s, want %s", status, describeOffered(reply), want.uuid)
					}
					if want.state == StateQueued {
						want.state = StateInFlight
						want.attempts++
					}
				}
				checkInvariants()
			},
			"invalidOrForeignReport": func(rt *rapid.T) {
				enrol := rapid.SampledFrom(enrols).Draw(rt, "enrol")
				if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: "does-not-exist", Status: "Acknowledged"}); !errors.Is(err, ErrUnknownCommand) {
					rt.Fatalf("unknown uuid err = %v, want ErrUnknownCommand", err)
				}
				if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: "any", Status: "BogusStatus"}); !errors.Is(err, ErrInvalidCommand) {
					rt.Fatalf("invalid status err = %v, want ErrInvalidCommand", err)
				}
				other := enrols[1]
				if enrol == enrols[1] {
					other = enrols[0]
				}
				for _, mc := range model {
					if mc.enrolment == other {
						if _, err := machine.ReportAndNext(enrol, Result{CommandUUID: mc.uuid, Status: "Acknowledged"}); !errors.Is(err, ErrWrongEnrolment) {
							rt.Fatalf("foreign uuid err = %v, want ErrWrongEnrolment", err)
						}
						break
					}
				}
				checkInvariants()
			},
			"advanceClock": func(rt *rapid.T) {
				step := time.Duration(rapid.IntRange(0, 180).Draw(rt, "minutes")) * time.Minute
				now = now.Add(step)
			},
			"parkExpired": func(rt *rapid.T) {
				wantNew := parkExpectedInModel(uuid.Nil, ^uint64(0), true)
				alarms := machine.ParkExpired()
				if len(alarms) != wantNew {
					rt.Fatalf("ParkExpired returned %d alarms, want %d", len(alarms), wantNew)
				}
				checkInvariants()
			},
		})
	})
}

func TestPropertyMachinePriorityPreemptionAndLostMode(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
		machine := NewMachine(func() time.Time { return now })
		enrol := uuid.New()

		n := rapid.IntRange(2, 12).Draw(rt, "count")
		var cmds []QueueCommand
		for i := range n {
			kind := rapid.SampledFrom([]string{
				"DeviceInformation",
				"SecurityInfo",
				"DisableLostMode",
				"EnableLostMode",
				"DeviceLock",
				"EraseDevice",
			}).Draw(rt, fmt.Sprintf("kind-%d", i))
			ttl := time.Hour
			if kind == "DisableLostMode" && rapid.Bool().Draw(rt, fmt.Sprintf("short-%d", i)) {
				ttl = time.Minute
			}
			cmd := QueueCommand{
				EnrolmentID: enrol,
				UUID:        fmt.Sprintf("p-%d", i),
				RequestType: kind,
				Raw:         []byte{byte('a' + i)},
				ExpiresAt:   now.Add(ttl),
			}
			if err := machine.Enqueue(cmd); err != nil {
				rt.Fatal(err)
			}
			cmds = append(cmds, cmd)
		}

		// liveSnapshot captures live queue entries in enqueue order BEFORE ReportAndNext runs.
		liveHasPriority := func(live []Snapshot, idx int) bool {
			if !isPriorityKind(live[idx].RequestType) {
				return false
			}
			if live[idx].RequestType == "EnableLostMode" {
				for j := range idx {
					if live[j].RequestType == "DisableLostMode" {
						return false
					}
				}
			}
			return true
		}
		capturePreCall := func(completingUUID string) (live []Snapshot, inFlightID string) {
			for _, c := range cmds {
				if c.UUID == completingUUID {
					continue
				}
				snap, ok := machine.Command(c.UUID)
				if !ok || (snap.State != StateQueued && snap.State != StateInFlight) || !snap.ExpiresAt.After(now) {
					continue
				}
				if snap.State == StateInFlight {
					if inFlightID != "" {
						rt.Fatalf("multiple in-flight commands before call: %s and %s", inFlightID, snap.UUID)
					}
					inFlightID = snap.UUID
				}
				live = append(live, snap)
			}
			return live, inFlightID
		}
		verifySelection := func(step string, live []Snapshot, inFlightID string, reply Reply) {
			if len(live) == 0 {
				if reply.Command != nil {
					rt.Fatalf("%s: unexpected delivery %s when no live commands remain", step, describeOffered(reply))
				}
				return
			}
			if reply.Command == nil {
				rt.Fatalf("%s: empty delivery when %d live commands remain", step, len(live))
			}
			if inFlightID != "" {
				if reply.Command.UUID != inFlightID {
					rt.Fatalf("%s: delivered %s instead of pre-call in-flight %s", step, reply.Command.UUID, inFlightID)
				}
				return
			}
			gotIdx := slices.IndexFunc(live, func(s Snapshot) bool { return s.UUID == reply.Command.UUID })
			if gotIdx < 0 {
				rt.Fatalf("%s: delivered command %s is not in pre-call live set", step, reply.Command.UUID)
			}
			gotPriority := liveHasPriority(live, gotIdx)
			for j := range gotIdx {
				earlierPriority := liveHasPriority(live, j)
				if earlierPriority || !gotPriority {
					rt.Fatalf("%s: command %s (%s, prio=%t) delivered ahead of earlier %s (%s, prio=%t)",
						step, reply.Command.UUID, reply.Command.RequestType, gotPriority,
						live[j].UUID, live[j].RequestType, earlierPriority)
				}
			}
			for k := gotIdx + 1; k < len(live); k++ {
				if !gotPriority && liveHasPriority(live, k) {
					rt.Fatalf("%s: ordinary command %s (%s) delivered ahead of priority %s (%s)",
						step, reply.Command.UUID, reply.Command.RequestType,
						live[k].UUID, live[k].RequestType)
				}
			}
		}

		// Optionally make the first queued command in-flight, defer it, or advance clock past short DisableLostMode TTLs.
		if rapid.Bool().Draw(rt, "pollFirst") {
			live, inFlight := capturePreCall("")
			first, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
			if err != nil {
				rt.Fatalf("initial poll failed: %v", err)
			}
			verifySelection("initial-poll", live, inFlight, first)
			if rapid.Bool().Draw(rt, "deferWithNotNow") {
				if reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: first.Command.UUID, Status: "NotNow"}); err != nil || !reply.EndSession {
					rt.Fatalf("NotNow failed: %#v, %v", reply, err)
				}
			} else {
				// Retry poll must repeat the exact in-flight command even when priority work exists.
				live, inFlight = capturePreCall("")
				retry, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
				if err != nil {
					rt.Fatalf("retry poll failed: %v", err)
				}
				verifySelection("retry-poll", live, inFlight, retry)
				live, inFlight = capturePreCall(first.Command.UUID)
				afterAck, err := machine.ReportAndNext(enrol, Result{CommandUUID: first.Command.UUID, Status: "Acknowledged"})
				if err != nil {
					rt.Fatal(err)
				}
				verifySelection("ack-first", live, inFlight, afterAck)
			}
		}

		if rapid.Bool().Draw(rt, "expireShortDisable") {
			now = now.Add(2 * time.Minute)
		}

		// Optionally settle an un-offered DisableLostMode directly via ReportAndNext to exercise
		// non-live (acknowledged/failed) DisableLostMode entries alongside EnableLostMode.
		if rapid.Bool().Draw(rt, "ackOneDisable") {
			for _, c := range cmds {
				snap, ok := machine.Command(c.UUID)
				if ok && c.RequestType == "DisableLostMode" && snap.State == StateQueued && snap.ExpiresAt.After(now) {
					live, inFlight := capturePreCall(c.UUID)
					reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: c.UUID, Status: "Acknowledged"})
					if err != nil {
						rt.Fatal(err)
					}
					verifySelection("ack-disable", live, inFlight, reply)
					break
				}
			}
		}

		// Drain remaining live commands and validate every selection against pre-call queue state.
		for {
			live, inFlight := capturePreCall("")
			reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
			if err != nil {
				rt.Fatal(err)
			}
			verifySelection("drain-poll", live, inFlight, reply)
			if len(live) == 0 {
				break
			}
			liveAfterAck, inFlightAfterAck := capturePreCall(reply.Command.UUID)
			afterAck, err := machine.ReportAndNext(enrol, Result{CommandUUID: reply.Command.UUID, Status: "Acknowledged"})
			if err != nil {
				rt.Fatal(err)
			}
			verifySelection("drain-ack", liveAfterAck, inFlightAfterAck, afterAck)
		}
	})
}

func TestPropertyMachineLostModeOrderPermutations(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
		machine := NewMachine(func() time.Time { return now })
		enrol := uuid.New()

		base := []string{"DeviceInformation", "DisableLostMode", "EnableLostMode"}
		perm := rapid.Permutation(base).Draw(rt, "perm")
		disableResolution := rapid.SampledFrom([]string{"live", "expired", "acknowledged"}).Draw(rt, "disableResolution")

		var disableID string
		for i, kind := range perm {
			id := fmt.Sprintf("lm-%d", i)
			ttl := time.Hour
			if kind == "DisableLostMode" {
				disableID = id
				if disableResolution == "expired" {
					ttl = time.Minute
				}
			}
			if err := machine.Enqueue(QueueCommand{
				EnrolmentID: enrol,
				UUID:        id,
				RequestType: kind,
				Raw:         []byte(id),
				ExpiresAt:   now.Add(ttl),
			}); err != nil {
				rt.Fatal(err)
			}
		}
		switch disableResolution {
		case "expired":
			now = now.Add(2 * time.Minute)
		case "acknowledged":
			// Directly mark DisableLostMode terminal without polling the head first, so
			// EnableLostMode + DeviceInformation remain queued behind a non-live Disable.
			// Note: ReportAndNext also delivers the next queued command on completion.
			reply, err := machine.ReportAndNext(enrol, Result{CommandUUID: disableID, Status: "Acknowledged"})
			if err != nil {
				rt.Fatal(err)
			}
			// EnableLostMode must beat DeviceInformation when DisableLostMode is already settled.
			if reply.Command == nil || reply.Command.RequestType != "EnableLostMode" {
				rt.Fatalf("after acknowledged DisableLostMode, delivered %s, want EnableLostMode", describeOffered(reply))
			}
			return
		}

		reply, err := machine.ReportAndNext(enrol, Result{Status: "Idle"})
		if err != nil || reply.Command == nil {
			rt.Fatalf("poll failed: %#v, %v", reply, err)
		}
		infoIdx := slices.Index(perm, "DeviceInformation")
		disableIdx := slices.Index(perm, "DisableLostMode")
		enableIdx := slices.Index(perm, "EnableLostMode")
		switch {
		case disableResolution == "expired":
			if reply.Command.RequestType != "EnableLostMode" {
				rt.Fatalf("perm=%v (expired Disable): delivered %s, want EnableLostMode", perm, reply.Command.RequestType)
			}
		case enableIdx < disableIdx:
			if reply.Command.RequestType != "EnableLostMode" {
				rt.Fatalf("perm=%v (Enable before Disable): delivered %s, want EnableLostMode", perm, reply.Command.RequestType)
			}
		default:
			// Live DisableLostMode ahead of EnableLostMode holds EnableLostMode in ordinary FIFO order.
			wantIdx := min(infoIdx, disableIdx)
			if reply.Command.RequestType != perm[wantIdx] {
				rt.Fatalf("perm=%v (live Disable before Enable): delivered %s, want %s", perm, reply.Command.RequestType, perm[wantIdx])
			}
		}
	})
}

func TestPropertyCommandPureHelpers(t *testing.T) {
	states := []State{StateQueued, StateInFlight, StateAcknowledged, StateFailed, StateParked, StateCancelled}
	statuses := []string{"Idle", "NotNow", "Acknowledged", "Error", "CommandFormatError", "Other"}
	closedTypes := []string{"SetRecoveryLock", "VerifyRecoveryLock", "ActivationLockBypassCode", "AccountConfiguration", "SetAutoAdminPassword"}

	rapid.Check(t, func(rt *rapid.T) {
		st := rapid.SampledFrom(states).Draw(rt, "state")
		status := rapid.SampledFrom(statuses).Draw(rt, "status")
		got := contradictsSettled(st, status)
		switch st {
		case StateAcknowledged:
			if got != (status != "Acknowledged") {
				rt.Fatalf("contradictsSettled(acknowledged, %q) = %t", status, got)
			}
		case StateFailed:
			want := status == "Acknowledged" || !isTerminal(status)
			if got != want {
				rt.Fatalf("contradictsSettled(failed, %q) = %t, want %t", status, got, want)
			}
		default:
			if got {
				rt.Fatalf("non-settled state %s contradicted %q", st, status)
			}
		}

		reqType := rapid.SampledFrom(closedTypes).Draw(rt, "closedType")
		cmdUUID := uuid.NewString()
		if !validClosedQueuedPayload(QueueCommand{UUID: cmdUUID, RequestType: reqType, Raw: sealedPlaceholder(reqType)}) {
			rt.Fatalf("sealedPlaceholder rejected for %s", reqType)
		}
		if validClosedQueuedPayload(QueueCommand{UUID: cmdUUID, RequestType: reqType, Raw: []byte("<plist><dict/></plist>")}) {
			rt.Fatalf("arbitrary plaintext accepted for closed request %s", reqType)
		}
	})
}
