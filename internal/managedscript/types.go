package managedscript

import (
	"errors"
	"fmt"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

var (
	ErrInvalid = errors.New("managed script input is invalid")
	// ErrBodyMark is an ErrInvalid that the person can correct: the body starts
	// with a byte order mark, which no signed document may carry.
	ErrBodyMark     = fmt.Errorf("%w: the body starts with a byte order mark", ErrInvalid)
	ErrForbidden    = errors.New("managed script authority is unavailable")
	ErrUnavailable  = errors.New("managed script store is unavailable")
	ErrNotFound     = errors.New("managed script is unavailable")
	ErrConflict     = errors.New("managed script conflicts with an existing record")
	ErrUnauthorized = errors.New("managed script device is not authorised")
)

// Who a revision runs as. An administrator chooses, and the console offers root
// first. A signed-in user can stop their own script or alter its output, so its
// result is that user's word. A revision written before script work may name the
// signed-in user too. Its approvals have ended, so it needs a new one like any other.
const (
	ContextRoot         = "root"
	ContextSignedInUser = "signed-in-user"
)

// Contexts of revisions written before script work. They stay readable as
// history and run nowhere.
const (
	ContextCoordinatorRoot = "coordinator-root"
	ContextDaemonNonRoot   = "daemon-non-root"
)

// Frequencies an assignment can take. On demand names the groups a script is
// meant for and delivers nothing by itself.
const (
	FrequencyOnce      = "once"
	FrequencyRecurring = "recurring"
	FrequencyOnDemand  = "on-demand"
)

// Triggers say how a delivered entry came about.
const (
	TriggerAssignment = "assignment"
	TriggerRunNow     = "run-now"
	TriggerRetry      = "retry"
	// TriggerPackage is a run for a package catalogue item. The library never asks for one.
	TriggerPackage = "package"
)

var limits = func() adminapi.ManagedScriptLimits {
	value, err := adminapi.ManagedScriptLimitsV1()
	if err != nil {
		panic(err)
	}
	return value
}()

// Limits returns the strictly parsed bounds the routes also need.
func Limits() adminapi.ManagedScriptLimits { return limits }

// RequestBytes returns the admin request body bound. The strict limits
// parser refuses a non-positive bound, so zero is never a live value.
func RequestBytes() uint64 {
	if limits.RequestBytes <= 0 {
		return 0
	}
	return uint64(limits.RequestBytes)
}

// requestLead is the least time a queued Run now or retry needs left for another
// request to rely on it. The Mac must fetch and start it before it expires.
func requestLead() time.Duration {
	return time.Duration(limits.Protocol.DurationMillisecondsMaximum) * time.Millisecond
}

// Parameter is one named, non-secret value that the script reads from its
// environment. A secret never travels as a parameter.
type Parameter struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// Source names a fact about the Mac. The signer fills the value in for each
	// Mac, so Value stays empty here and in every stored revision.
	Source string `json:"source,omitempty"`
}

// The facts a parameter may take its value from.
const (
	SourceDeviceName   = "device_name"
	SourceSerialNumber = "serial_number"
	SourceUserEmail    = "user_email"
)

// ParameterSources lists every source, in the order the console offers them.
func ParameterSources() []string {
	return []string{SourceDeviceName, SourceSerialNumber, SourceUserEmail}
}

// Draft is the content of one revision. Body is omitted in detail responses
// served to group-limited script runners.
type Draft struct {
	Interpreter          string      `json:"interpreter"`
	ExecutionContext     string      `json:"executionContext"`
	Body                 string      `json:"body,omitempty"`
	Parameters           []Parameter `json:"parameters"`
	TimeoutMilliseconds  int         `json:"timeoutMilliseconds"`
	OutputBytesPerStream int         `json:"outputBytesPerStream"`
}

// CreateInput creates a script with its first revision.
type CreateInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Draft
}

// Revision is one immutable revision as the console reads it.
type Revision struct {
	Revision  int64     `json:"revision"`
	CreatedAt time.Time `json:"createdAt"`
	Draft
}

// AssignmentInput is one group with its frequency and retry count.
type AssignmentInput struct {
	// ApprovedRevision is the revision the administrator reviewed.
	ApprovedRevision int64  `json:"approvedRevision"`
	GroupID          string `json:"groupId"`
	Frequency        string `json:"frequency"`
	IntervalSeconds  int    `json:"intervalSeconds"`
	RetryCount       int    `json:"retryCount"`
}

// Assignment is one live assignment as the console reads it.
type Assignment struct {
	ID              string    `json:"id"`
	GroupID         string    `json:"groupId"`
	GroupName       string    `json:"groupName"`
	Frequency       string    `json:"frequency"`
	IntervalSeconds *int      `json:"intervalSeconds"`
	RetryCount      int       `json:"retryCount"`
	AssignedAt      time.Time `json:"assignedAt"`
	// SkippedTargets is the group members the script is not delivered to.
	SkippedTargets []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}

// Summary is the library row.
type Summary struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Description      string     `json:"description"`
	LatestRevision   int64      `json:"latestRevision"`
	Interpreter      string     `json:"interpreter"`
	ExecutionContext string     `json:"executionContext"`
	CreatedAt        time.Time  `json:"createdAt"`
	ArchivedAt       *time.Time `json:"archivedAt"`
	Assignments      int        `json:"assignments"`
	Runs             int        `json:"runs"`
	FailedRuns       int        `json:"failedRuns"`
	// LatestRevisionApproved says a live assignment approves the latest
	// revision, so a scripts.run holder can run it.
	LatestRevisionApproved bool `json:"latestRevisionApproved"`
}

// Script is one script with its revisions, live assignments and any most
// recent publish-ended assignments.
type Script struct {
	Summary
	Revisions      []Revision   `json:"revisions"`
	AssignmentList []Assignment `json:"assignmentList"`
	// PreviousAssignments is the most recent batch of assignments ended by
	// publishing a revision, while no live assignments exist and no later
	// assignment edit or archive replaced them.
	PreviousAssignments []Assignment `json:"previousAssignments"`
	// AgentUpdateNeeded counts the assigned Macs whose agent cannot run scripts
	// yet, and WaitingForRoom those whose signed work leaves this one out: it did not
	// fit, or a value could not be read. The document does not say which.
	AgentUpdateNeeded int `json:"agentUpdateNeeded"`
	WaitingForRoom    int `json:"waitingForRoom"`
}

// RunRequest is one queued Run now or scheduled one-off delivery.
type RunRequest struct {
	ID             string     `json:"id"`
	DeviceID       string     `json:"deviceId"`
	ScriptRevision int64      `json:"scriptRevision"`
	StartsAt       *time.Time `json:"startsAt"`
	ExpiresAt      time.Time  `json:"expiresAt"`
	// AgentUpdateNeeded says this Mac's agent cannot run scripts yet, so the
	// request lapses unless the agent is updated first.
	AgentUpdateNeeded bool `json:"agentUpdateNeeded"`
}

// ScheduledRun is one pending scheduled one-off run awaiting its start time or handoff.
type ScheduledRun struct {
	ID             string    `json:"id"`
	DeviceID       string    `json:"deviceId"`
	DeviceName     string    `json:"deviceName"`
	ScriptID       string    `json:"scriptId"`
	ScriptName     string    `json:"scriptName"`
	ScriptRevision int64     `json:"scriptRevision"`
	RequestedAt    time.Time `json:"requestedAt"`
	StartsAt       time.Time `json:"startsAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

// ScheduledRunFilter selects pending scheduled runs for one script in
// starts_at ascending, id ascending order.
type ScheduledRunFilter struct {
	ScriptID string
	Limit    int
	After    *time.Time
	AfterID  string
}

// Stream is one captured, device-masked output stream.
type Stream struct {
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
}

// RunView is the bounded record of one run.
type RunView struct {
	RunID          string `json:"runId"`
	DeviceID       string `json:"deviceId"`
	DeviceName     string `json:"deviceName"`
	ScriptID       string `json:"scriptId"`
	ScriptName     string `json:"scriptName"`
	ScriptRevision int64  `json:"scriptRevision"`
	Trigger        string `json:"trigger"`
	// RunAs is who the script ran as. It is nil for a run made through a policy.
	RunAs                *string   `json:"runAs"`
	StartedAt            time.Time `json:"startedAt"`
	EndedAt              time.Time `json:"endedAt"`
	DurationMilliseconds int       `json:"durationMilliseconds"`
	Outcome              string    `json:"outcome"`
	ExitCode             *int      `json:"exitCode"`
	Signal               *int      `json:"signal"`
	RefusalReason        *string   `json:"refusalReason"`
	Failed               bool      `json:"failed"`
	// MayStillBeRunning says a process the script started could not be ended.
	MayStillBeRunning bool      `json:"mayStillBeRunning"`
	Stdout            *Stream   `json:"stdout"`
	Stderr            *Stream   `json:"stderr"`
	ReceivedAt        time.Time `json:"receivedAt"`
}

// WaitingRun is one script that a Mac holds until someone signs in. It has not
// run, so it is neither a run nor a failure.
type WaitingRun struct {
	DeviceID       string `json:"deviceId"`
	DeviceName     string `json:"deviceName"`
	ScriptID       string `json:"scriptId"`
	ScriptName     string `json:"scriptName"`
	ScriptRevision int64  `json:"scriptRevision"`
	Trigger        string `json:"trigger"`
	// ReportedAt is when the Mac last said what it was waiting for.
	ReportedAt time.Time `json:"reportedAt"`
}

// RunFilter selects runs. A zero ScriptID or DeviceID matches any.
// Before alone excludes its timestamp. With both boundary IDs, it selects
// rows after that exact result in newest-first order.
type RunFilter struct {
	ScriptID       string
	DeviceID       string
	FailedOnly     bool
	Limit          int
	Before         *time.Time
	BeforeRunID    string
	BeforeDeviceID string
}
