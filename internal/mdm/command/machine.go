// Package command owns the MDM per-enrolment FIFO command state machine.
package command

import (
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
)

var (
	ErrInvalidCommand = errors.New("invalid MDM command")
	ErrUnknownCommand = errors.New("unknown MDM command")
	ErrWrongEnrolment = errors.New("MDM command does not belong to enrolment")
)

// DefaultCommandTTL is the documented one-week retention window. The sweeper
// parks overdue commands and raises an alarm rather than marking them failed.
const DefaultCommandTTL = 7 * 24 * time.Hour

// priorityRequestTypes are offered ahead of every other queued command, so a
// device that keeps deferring an older command can still be locked, erased or
// put in Lost Mode on its next poll. Among themselves they keep enqueue order.
// LockNextMDMCommandForEnrolment and clearDeferredHeadWakeSQL read this set.
//
// EnableLostMode gives up its priority while an older DisableLostMode is still
// live: delivered the other way round, the device would end out of Lost Mode
// although the owner's last instruction put it in.
var priorityRequestTypes = []string{"EraseDevice", "DeviceLock", "EnableLostMode"}

// State is the durable queue state. Expiry always parks; it never becomes a
// device execution failure.
type State string

const (
	StateQueued       State = "queued"
	StateInFlight     State = "in_flight"
	StateAcknowledged State = "acknowledged"
	StateFailed       State = "failed"
	StateParked       State = "parked"
	StateCancelled    State = "cancelled"
)

// QueueCommand is a command queued for one enrolment. EnrolmentID, rather
// than a device channel identifier, is the sole downstream relationship key.
type QueueCommand struct {
	EnrolmentID uuid.UUID
	UUID        string
	RequestType string
	Raw         []byte
	ExpiresAt   time.Time
}

// Result is a device's status report for a command. An empty CommandUUID is
// the ordinary Idle poll.
type Result struct {
	CommandUUID string
	Status      string
	Raw         []byte
}

// HistoryEntry preserves every distinct status transition. In particular, a
// later Acknowledged result cannot erase a preceding NotNow result.
type HistoryEntry struct {
	Status     string
	ReceivedAt time.Time
	Raw        []byte
}

// Alarm identifies an operator-visible parked command condition.
type Alarm struct {
	EnrolmentID uuid.UUID
	CommandUUID string
	Reason      string
}

// Reply deliberately represents the zero-byte session end separately from a
// normal empty command response. HTTP handlers must not serialize a plist
// when EndSession is true.
type Reply struct {
	Command    *QueueCommand
	EndSession bool
	Body       []byte
}

// Snapshot is a safe copy of queue state for tests, persistence adapters and
// operator read models.
type Snapshot struct {
	QueueCommand
	State    State
	Attempts int
	SentAt   time.Time
}

type queuedCommand struct {
	Snapshot
	history []HistoryEntry
	order   uint64
}

// Machine is the protocol state transition layer. Its in-memory form makes
// protocol invariants testable; the SQL queries in db/queries/mdm/commands.sql
// persist the identical fields in the production adapter.
type Machine struct {
	now      func() time.Time
	next     uint64
	commands map[string]*queuedCommand
	queues   map[uuid.UUID][]string
	alarms   []Alarm
}

func NewMachine(now func() time.Time) *Machine {
	if now == nil {
		now = time.Now
	}
	return &Machine{now: now, commands: make(map[string]*queuedCommand), queues: make(map[uuid.UUID][]string)}
}

func (machine *Machine) Enqueue(command QueueCommand) error {
	if machine == nil || command.EnrolmentID == uuid.Nil || command.UUID == "" || command.RequestType == "" || len(command.Raw) == 0 || command.ExpiresAt.IsZero() {
		return ErrInvalidCommand
	}
	if _, exists := machine.commands[command.UUID]; exists {
		return ErrInvalidCommand
	}
	machine.next++
	cloned := cloneCommand(command)
	machine.commands[command.UUID] = &queuedCommand{Snapshot: Snapshot{QueueCommand: cloned, State: StateQueued}, order: machine.next}
	machine.queues[command.EnrolmentID] = append(machine.queues[command.EnrolmentID], command.UUID)
	return nil
}

// ReportAndNext accepts one status and selects at most one command. NotNow is
// terminal for this HTTP session: it requeues the command and returns a
// zero-byte body so the device's automatic re-poll remains intact.
func (machine *Machine) ReportAndNext(enrolmentID uuid.UUID, result Result) (Reply, error) {
	if machine == nil || enrolmentID == uuid.Nil || result.Status == "" {
		return Reply{}, ErrInvalidCommand
	}
	if result.CommandUUID != "" {
		if !knownStatus(result.Status) {
			return Reply{}, ErrInvalidCommand
		}
		command, exists := machine.commands[result.CommandUUID]
		if !exists {
			return Reply{}, ErrUnknownCommand
		}
		if command.EnrolmentID != enrolmentID {
			return Reply{}, ErrWrongEnrolment
		}
		if command.State == StateCancelled {
			return Reply{EndSession: true, Body: []byte{}}, nil
		}
		if !hasStatus(command.history, result.Status) {
			command.history = append(command.history, HistoryEntry{Status: result.Status, ReceivedAt: machine.now().UTC(), Raw: append([]byte(nil), result.Raw...)})
		}
		if result.Status == "NotNow" {
			if command.State == StateInFlight {
				command.State = StateQueued
			}
			return Reply{EndSession: true, Body: []byte{}}, nil
		}
		if isTerminal(result.Status) && (command.State == StateQueued || command.State == StateInFlight) {
			if settledStatus(command.RequestType, result.Status, result.Raw) == "Acknowledged" {
				command.State = StateAcknowledged
			} else {
				command.State = StateFailed
			}
		}
	}

	return machine.nextFor(enrolmentID), nil
}

func (machine *Machine) nextFor(enrolmentID uuid.UUID) Reply {
	queue := append([]string(nil), machine.queues[enrolmentID]...)
	now := machine.now()
	priority := make(map[string]bool, len(queue))
	for _, id := range queue {
		// An outstanding command is offered again before anything else, so a
		// retry or concurrent poll never opens a second one.
		priority[id] = machine.commands[id].State == StateInFlight || machine.hasPriority(machine.commands[id], queue, now)
	}
	sort.SliceStable(queue, func(left, right int) bool {
		leftSent, rightSent := machine.commands[queue[left]].State == StateInFlight, machine.commands[queue[right]].State == StateInFlight
		if leftSent != rightSent {
			return leftSent
		}
		if priority[queue[left]] != priority[queue[right]] {
			return priority[queue[left]]
		}
		return machine.commands[queue[left]].order < machine.commands[queue[right]].order
	})
	for _, id := range queue {
		command := machine.commands[id]
		if command.State != StateQueued && command.State != StateInFlight {
			continue
		}
		if !command.ExpiresAt.After(machine.now()) {
			command.State = StateParked
			machine.alarms = append(machine.alarms, Alarm{EnrolmentID: command.EnrolmentID, CommandUUID: command.UUID, Reason: "expired"})
			continue
		}
		if command.State == StateQueued {
			command.State = StateInFlight
			command.Attempts++
			command.SentAt = machine.now().UTC()
		}
		cloned := cloneCommand(command.QueueCommand)
		return Reply{Command: &cloned, Body: append([]byte(nil), command.Raw...)}
	}
	return Reply{}
}

// hasPriority mirrors the ordering key of LockNextMDMCommandForEnrolment.
func (machine *Machine) hasPriority(command *queuedCommand, queue []string, now time.Time) bool {
	if !slices.Contains(priorityRequestTypes, command.RequestType) {
		return false
	}
	if command.RequestType != "EnableLostMode" {
		return true
	}
	for _, id := range queue {
		other := machine.commands[id]
		live := (other.State == StateQueued || other.State == StateInFlight) && other.ExpiresAt.After(now)
		if live && other.RequestType == "DisableLostMode" && other.order < command.order {
			return false
		}
	}
	return true
}

// ParkExpired enforces the command retention window. It returns one alarm for
// each newly parked command and never changes an expiry into StateFailed.
func (machine *Machine) ParkExpired() []Alarm {
	if machine == nil {
		return nil
	}
	var alarms []Alarm
	for _, command := range machine.commands {
		if (command.State == StateQueued || command.State == StateInFlight) && !command.ExpiresAt.After(machine.now()) {
			command.State = StateParked
			alarm := Alarm{EnrolmentID: command.EnrolmentID, CommandUUID: command.UUID, Reason: "expired"}
			machine.alarms = append(machine.alarms, alarm)
			alarms = append(alarms, alarm)
		}
	}
	return alarms
}

func (machine *Machine) Alarms() []Alarm {
	if machine == nil {
		return nil
	}
	return append([]Alarm(nil), machine.alarms...)
}

func (machine *Machine) Command(commandUUID string) (Snapshot, bool) {
	command, ok := machine.commands[commandUUID]
	if !ok {
		return Snapshot{}, false
	}
	snapshot := command.Snapshot
	snapshot.QueueCommand = cloneCommand(snapshot.QueueCommand)
	return snapshot, true
}

func (machine *Machine) History(commandUUID string) []HistoryEntry {
	command, ok := machine.commands[commandUUID]
	if !ok {
		return nil
	}
	history := make([]HistoryEntry, len(command.history))
	for index, entry := range command.history {
		history[index] = HistoryEntry{Status: entry.Status, ReceivedAt: entry.ReceivedAt, Raw: append([]byte(nil), entry.Raw...)}
	}
	return history
}

func hasStatus(history []HistoryEntry, status string) bool {
	for _, entry := range history {
		if entry.Status == status {
			return true
		}
	}
	return false
}

func isTerminal(status string) bool {
	switch status {
	case "Acknowledged", "Error", "CommandFormatError", "Idle":
		return status != "Idle"
	default:
		return false
	}
}

func knownStatus(status string) bool {
	switch status {
	case "Idle", "NotNow", "Acknowledged", "Error", "CommandFormatError":
		return true
	default:
		return false
	}
}

func cloneCommand(command QueueCommand) QueueCommand {
	command.Raw = append([]byte(nil), command.Raw...)
	return command
}
