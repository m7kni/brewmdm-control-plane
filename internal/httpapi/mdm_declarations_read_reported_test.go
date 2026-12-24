package httpapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// The declarations read carries, per assignment, what the device's latest status
// report says about that declaration: active, valid and its reasons, classified
// against the current revision. A report from an earlier authentication
// generation says nothing.
func TestMDMDeclarationsReadShowsDeviceReportedDeclarationStatus(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	server := declarationsReadServer(t, h.ApplicationPool(), 100)
	identity := seedDeclarationsReader(ctx, t, h, 0, "owner")
	if _, err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.reported-test", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{identity.enrolment}}); err != nil {
		t.Fatal(err)
	}
	var channel, token, revisionID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, identity.enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT r.server_token, r.id::text FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.identifier='com.example.reported-test'`).Scan(&token, &revisionID); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	read := func() MDMDeclarationReadAssignment {
		t.Helper()
		status, body := declarationsReadHTTP(t, server, identity, nil)
		var result MDMDeclarationsRead
		if status != 200 || json.Unmarshal([]byte(body), &result) != nil || len(result.Items) != 1 || len(result.Items[0].Assignments) != 1 {
			t.Fatalf("status=%d body=%s", status, body)
		}
		return result.Items[0].Assignments[0]
	}
	if got := read(); got.Reported != nil {
		t.Fatalf("no report yet: reported=%+v, want null", got.Reported)
	}
	reportID := uuid.New()
	exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{},"FullReport":true}'::jsonb,decode(repeat('ab',32),'hex'),(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$3))`, reportID, identity.enrolment, channel)
	setItem := func(item string) {
		t.Helper()
		exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, identity.enrolment)
		exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) VALUES ($1,'management.declarations','management.declarations',jsonb_build_object('activations',$2::jsonb),$3,clock_timestamp())`, identity.enrolment, `[`+item+`]`, reportID)
	}
	checkRevision := func(label, expectedJSON string) {
		t.Helper()
		status, body := declarationsReadHTTP(t, server, identity, nil)
		var wire struct {
			Items []struct {
				Assignments []struct {
					Reported struct {
						RevisionID json.RawMessage `json:"revisionId"`
					} `json:"reported"`
				} `json:"assignments"`
			} `json:"items"`
		}
		if status != 200 || json.Unmarshal([]byte(body), &wire) != nil || len(wire.Items) != 1 || len(wire.Items[0].Assignments) != 1 {
			t.Fatalf("%s: unexpected HTTP response, status=%d", label, status)
		}
		if got := string(wire.Items[0].Assignments[0].Reported.RevisionID); got != expectedJSON {
			t.Fatalf("%s: reported revisionId = %q, want %s", label, got, expectedJSON)
		}
		if strings.Contains(body, token) || strings.Contains(body, `"server-token"`) {
			t.Fatalf("%s: report exposed a server token", label)
		}
	}
	type want struct {
		state   string
		active  bool
		valid   string
		reasons []string
	}
	check := func(label string, expected want) {
		t.Helper()
		got := read().Reported
		if got == nil || got.State != expected.state || got.Active == nil || *got.Active != expected.active || got.Valid == nil || *got.Valid != expected.valid || got.ObservedAt == nil || len(got.Reasons) != len(expected.reasons) {
			raw, _ := json.Marshal(got)
			t.Fatalf("%s: reported=%s, want %+v", label, raw, expected)
		}
		for index, code := range expected.reasons {
			if got.Reasons[index].Code != code {
				t.Fatalf("%s: reasons=%+v, want %v", label, got.Reasons, expected.reasons)
			}
		}
	}
	setItem(`{"identifier":"com.example.reported-test","server-token":"` + token + `","active":true,"valid":"valid"}`)
	check("active and valid", want{"matched", true, "valid", nil})
	checkRevision("current revision", `"`+revisionID+`"`)
	setItem(`{"identifier":"com.example.reported-test","server-token":"` + token + `","active":false,"valid":"valid"}`)
	check("inactive", want{"inactive", false, "valid", nil})
	setItem(`{"identifier":"com.example.reported-test","server-token":"` + token + `","active":false,"valid":"invalid","reasons":[{"code":"Error.ConfigurationCannotBeApplied","description":"The configuration is not supported."}]}`)
	check("invalid with a reason", want{"invalid", false, "invalid", []string{"Error.ConfigurationCannotBeApplied"}})
	if got := read().Reported; got.Reasons[0].Description != "The configuration is not supported." {
		t.Fatalf("reason text lost: %+v", got.Reasons)
	}
	// Make a different stored revision current without changing the device's
	// report. The old observation still names the original revision.
	newRevision := uuid.New()
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)
SELECT $1,id,'{"StandardConfigurations":["com.example.other"]}'::jsonb FROM mdm_declarations WHERE identifier='com.example.reported-test'`, newRevision)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE identifier='com.example.reported-test'`, newRevision)
	check("older report", want{"stale-token", false, "invalid", []string{"Error.ConfigurationCannotBeApplied"}})
	checkRevision("previous revision", `"`+revisionID+`"`)
	setItem(`{"identifier":"com.example.reported-test","server-token":"` + strings.Repeat("0", 64) + `","active":true,"valid":"valid"}`)
	check("unrecognised token", want{"stale-token", true, "valid", nil})
	checkRevision("unrecognised revision", "null")
	setItem(`{"identifier":"com.example.reported-test","server-token":"` + token + `","active":true,"valid":"valid"}`)
	// A report from before a wipe and re-enrolment is not evidence about now.
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	if got := read(); got.Reported != nil {
		t.Fatalf("earlier-generation report shown: %+v", got.Reported)
	}
}

// Every reason the device reported comes back whole: no cap on how many, and no
// truncation of a code or description. The stored status fact is already bounded.
func TestMDMDeclarationsReadReturnsEveryReportedReasonInFull(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	server := declarationsReadServer(t, h.ApplicationPool(), 100)
	identity := seedDeclarationsReader(ctx, t, h, 0, "owner")
	if _, err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.reasons-test", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{identity.enrolment}}); err != nil {
		t.Fatal(err)
	}
	var channel, token string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, identity.enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT r.server_token FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.identifier='com.example.reasons-test'`).Scan(&token); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	reportID := uuid.New()
	exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{},"FullReport":true}'::jsonb,decode(repeat('ac',32),'hex'),(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$3))`, reportID, identity.enrolment, channel)
	type reason struct {
		Code        string `json:"code"`
		Description string `json:"description"`
	}
	sent := []reason{}
	for index := range 9 {
		sent = append(sent, reason{Code: strings.Repeat("c", 200+index), Description: strings.Repeat("d", 700+index)})
	}
	item, err := json.Marshal(map[string]any{"identifier": "com.example.reasons-test", "server-token": token, "active": false, "valid": "invalid", "reasons": sent})
	if err != nil {
		t.Fatal(err)
	}
	value, err := json.Marshal(map[string]any{"activations": []json.RawMessage{item}})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) VALUES ($1,'management.declarations','management.declarations',$2::jsonb,$3,clock_timestamp())`, identity.enrolment, string(value), reportID)
	status, body := declarationsReadHTTP(t, server, identity, nil)
	var result MDMDeclarationsRead
	if status != 200 || json.Unmarshal([]byte(body), &result) != nil || len(result.Items) != 1 || len(result.Items[0].Assignments) != 1 || result.Items[0].Assignments[0].Reported == nil {
		t.Fatalf("status=%d body length=%d", status, len(body))
	}
	got := result.Items[0].Assignments[0].Reported.Reasons
	if len(got) != len(sent) {
		t.Fatalf("returned %d reasons, want all %d", len(got), len(sent))
	}
	for index := range sent {
		if got[index].Code != sent[index].Code || got[index].Description != sent[index].Description {
			t.Fatalf("reason %d was altered: code %d bytes (want %d), description %d bytes (want %d)", index, len(got[index].Code), len(sent[index].Code), len(got[index].Description), len(sent[index].Description))
		}
	}
}

// A reason's details dictionary is returned as the device sent it, with a member
// whose key name is secret-bearing masked at any depth. Reasons without details
// carry null.
func TestDecodeDeclarationReportedCarriesReasonDetailsWithKeyMasking(t *testing.T) {
	t.Parallel()
	item := []byte(`{"identifier":"x","active":false,"valid":"invalid","reasons":[
		{"code":"Error.A","description":"d","details":{"text":"hello","count":12345678901234567890,"nested":{"ClientSecret":"s3cret-value","list":[{"password":"p"}]},"note":"password mentioned in a value stays"}},
		{"code":"Error.B","description":"no details"}]}`)
	reported := decodeDeclarationReported(item, nil, "invalid")
	if reported == nil || len(reported.Reasons) != 2 {
		t.Fatalf("reported=%+v", reported)
	}
	var details map[string]any
	if err := json.Unmarshal(reported.Reasons[0].Details, &details); err != nil {
		t.Fatalf("details %s: %v", reported.Reasons[0].Details, err)
	}
	if details["text"] != "hello" || details["note"] != "password mentioned in a value stays" {
		t.Fatalf("visible members changed: %s", reported.Reasons[0].Details)
	}
	if !strings.Contains(string(reported.Reasons[0].Details), "12345678901234567890") {
		t.Fatalf("number altered: %s", reported.Reasons[0].Details)
	}
	nested := details["nested"].(map[string]any)
	if nested["ClientSecret"] != "[masked]" || nested["list"].([]any)[0].(map[string]any)["password"] != "[masked]" {
		t.Fatalf("secret-bearing keys not masked: %s", reported.Reasons[0].Details)
	}
	if strings.Contains(string(reported.Reasons[0].Details), "s3cret-value") {
		t.Fatal("secret value leaked")
	}
	if string(reported.Reasons[1].Details) != "null" {
		t.Fatalf("absent details = %s, want null", reported.Reasons[1].Details)
	}
}
