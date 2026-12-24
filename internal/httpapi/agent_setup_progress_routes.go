package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

const agentSetupProgressPath = "/agent/v1/setup-progress"

// AgentSetupProgressService resolves the device from the bearer in the setup
// read's transaction, independently of browser and Owner credentials.
type AgentSetupProgressService interface {
	ForAgentSession(context.Context, endpoint.SessionTokenDigest) (setupprogress.Progress, error)
}

type agentSetupProgress struct {
	ReadAt time.Time                `json:"readAt"`
	Tasks  []agentSetupProgressTask `json:"tasks"`
}

type agentSetupProgressTask struct {
	Task        string                      `json:"task"`
	State       string                      `json:"state"`
	NextStep    string                      `json:"nextStep"`
	EvidencedAt *time.Time                  `json:"evidencedAt"`
	Software    *agentSetupProgressSoftware `json:"software"`
}

type agentSetupProgressSoftware struct {
	Name            string  `json:"name"`
	ExpectedVersion *string `json:"expectedVersion"`
	ObservedVersion *string `json:"observedVersion"`
}

func (r mdmSetupProgressRoutes) agent(w http.ResponseWriter, req *http.Request) {
	digest, _, ok := agentBearerDigests(req)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	if req.URL.ForceQuery || req.URL.RawQuery != "" || headerPresent(req, "Content-Type") ||
		headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") || !emptyBody(req) {
		agentSchemaFailure(w)
		return
	}
	result, err := r.config.AgentService.ForAgentSession(req.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil {
		switch {
		case errors.Is(err, setupprogress.ErrForbidden):
			agentAuthenticationFailure(w)
		case errors.Is(err, setupprogress.ErrNotFound):
			writeFailure(w, FailureSet{Resource: setupprogress.ErrNotFound})
		default:
			writeFailure(w, FailureSet{Dependency: setupprogress.ErrUnavailable})
		}
		return
	}
	// Do not send the console document. The Companion displays only these
	// rows; device, enrolment and generation identifiers stay on the server.
	out := agentSetupProgress{ReadAt: result.ReadAt, Tasks: make([]agentSetupProgressTask, 0, len(result.Tasks))}
	for _, task := range result.Tasks {
		row := agentSetupProgressTask{Task: task.Task, State: task.State, NextStep: task.NextStep, EvidencedAt: task.EvidencedAt}
		if task.Software != nil {
			row.Software = &agentSetupProgressSoftware{task.Software.Name, task.Software.ExpectedVersion, task.Software.ObservedVersion}
		}
		out.Tasks = append(out.Tasks, row)
	}
	body, err := json.Marshal(out)
	if err != nil || uint64(len(body)) > deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes {
		writeFailure(w, FailureSet{Dependency: setupprogress.ErrUnavailable})
		return
	}
	writeExactJSON(w, body)
}
