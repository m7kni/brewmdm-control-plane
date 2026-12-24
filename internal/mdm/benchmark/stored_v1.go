package benchmark

import (
	"bytes"
	"encoding/json"
)

// formatV1 is the first canonical format. It, the types below and the golden
// testdata/stored-v1.golden.json are frozen: earlier imports are stored in it.
const formatV1 = "brewmdm.macos-security-benchmark.v1"

type filePinV1 struct {
	Path string `json:"path"`
	Blob string `json:"blob"`
}

type documentV1 struct {
	Format string `json:"format"`
	Source struct {
		Project    string    `json:"project"`
		Repository string    `json:"repository"`
		Release    string    `json:"release"`
		Commit     string    `json:"commit"`
		Baseline   filePinV1 `json:"baseline"`
		Licence    struct {
			ID   string    `json:"id"`
			URL  string    `json:"url"`
			File filePinV1 `json:"file"`
		} `json:"licence"`
		Credits filePinV1 `json:"credits"`
	} `json:"source"`
	Attribution string `json:"attribution"`
	Baseline    struct {
		ID      string `json:"id"`
		OS      string `json:"os"`
		Version string `json:"version"`
	} `json:"baseline"`
	Scope struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"scope"`
	Consumers struct {
		AppleDeviceManagementRevision string        `json:"appleDeviceManagementRevision"`
		PosturePolicies               []policyRefV1 `json:"posturePolicies"`
	} `json:"consumers"`
	Rules []ruleV1 `json:"rules"`
}

type policyRefV1 struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

type ruleV1 struct {
	ID            string           `json:"id"`
	Path          string           `json:"path"`
	Blob          string           `json:"blob"`
	CheckID       *string          `json:"checkId"`
	Disposition   string           `json:"disposition"`
	Reason        string           `json:"reason"`
	Configuration *configurationV1 `json:"configuration"`
	Posture       *postureV1       `json:"posture"`
	Missing       *string          `json:"missing"`
}

type configurationV1 struct {
	Family      string      `json:"family"`
	Schema      string      `json:"schema"`
	PayloadType string      `json:"payloadType"`
	Keys        []settingV1 `json:"keys"`
	Target      struct {
		OS         string `json:"os"`
		OSVersion  string `json:"osVersion"`
		Channel    string `json:"channel"`
		Enrollment string `json:"enrollment"`
		Scope      string `json:"scope"`
		Supervised bool   `json:"supervised"`
	} `json:"target"`
}

type settingV1 struct {
	Path    string `json:"path"`
	Boolean *bool  `json:"boolean"`
}

type postureV1 struct {
	PolicyID      string `json:"policyId"`
	PolicyVersion int    `json:"policyVersion"`
	RuleID        string `json:"ruleId"`
	Fact          string `json:"fact"`
}

func readStoredV1(canonical []byte) (canonicalDocument, error) {
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	var stored documentV1
	if decoder.Decode(&stored) != nil || stored.Format != formatV1 {
		return canonicalDocument{}, refuse(RefusedCandidateEncoding)
	}
	var again bytes.Buffer
	encoder := json.NewEncoder(&again)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(stored) != nil || !bytes.Equal(bytes.TrimSuffix(again.Bytes(), []byte("\n")), canonical) {
		return canonicalDocument{}, refuse(RefusedCandidateEncoding)
	}
	source := stored.Source
	document := canonicalDocument{
		Format: stored.Format,
		Source: Source{
			Project: source.Project, Repository: source.Repository, Release: source.Release, Commit: source.Commit,
			Baseline: FilePin(source.Baseline), Credits: FilePin(source.Credits),
			Licence: Licence{ID: source.Licence.ID, URL: source.Licence.URL, File: FilePin(source.Licence.File)},
		},
		Attribution: stored.Attribution,
		Baseline:    canonicalBaseline{ID: stored.Baseline.ID, OS: stored.Baseline.OS, Version: stored.Baseline.Version},
		Scope:       Scope{Kind: stored.Scope.Kind, Name: stored.Scope.Name},
		Consumers:   consumers{AppleDeviceManagementRevision: stored.Consumers.AppleDeviceManagementRevision},
	}
	for _, policy := range stored.Consumers.PosturePolicies {
		document.Consumers.PosturePolicies = append(document.Consumers.PosturePolicies, policyRef(policy))
	}
	for _, rule := range stored.Rules {
		read := RevisionRule{
			ID: rule.ID, Path: rule.Path, Blob: rule.Blob, CheckID: rule.CheckID,
			Disposition: Disposition(rule.Disposition), Reason: Reason(rule.Reason), Missing: rule.Missing,
		}
		if binding := rule.Posture; binding != nil {
			read.Posture = &PostureBinding{PolicyID: binding.PolicyID, PolicyVersion: binding.PolicyVersion, RuleID: binding.RuleID, Fact: binding.Fact}
		}
		if intent := rule.Configuration; intent != nil {
			target := intent.Target
			read.Configuration = &Configuration{
				Family: intent.Family, Schema: intent.Schema, PayloadType: intent.PayloadType,
				Target: Target{OS: target.OS, OSVersion: target.OSVersion, Channel: target.Channel, Enrollment: target.Enrollment, Scope: target.Scope, Supervised: target.Supervised},
			}
			for _, setting := range intent.Keys {
				if setting.Boolean == nil {
					return canonicalDocument{}, refuse(RefusedCandidateEncoding)
				}
				read.Configuration.Keys = append(read.Configuration.Keys, Setting(setting))
			}
		}
		document.Rules = append(document.Rules, read)
	}
	return document, nil
}
