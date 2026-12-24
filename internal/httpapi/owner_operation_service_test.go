package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestOwnerOperationDetailFromViewProjectsClosedTargetVocabulary(t *testing.T) {
	t.Parallel()
	digest := operationServiceDigest(0x41)
	manifest := protocol.OperationOutputManifestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		Disposition:     "captured", ChunkDigests: []string{digest}, AggregateDigest: digest, RedactedBytes: 12,
	}
	manifestDigest, err := protocol.HashOperationV1(manifest)
	if err != nil {
		t.Fatalf("HashOperationV1() error = %v", err)
	}
	summary := protocol.OperationOutputSummaryV1{
		OperationBaseV1:  protocol.OperationBaseV1{SchemaID: protocol.OperationOutputSummaryV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		StdoutCategories: []string{"progress-upgrade"},
		StderrCategories: []string{"warning"},
		Termination:      "succeeded",
	}
	disposition := "authority-revoked-postcondition-unavailable"
	view := command.OperationView{
		Request: protocol.OperationRequestV1{
			OperationBaseV1:      protocol.OperationBaseV1{SchemaID: protocol.OperationRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:          "11111111-1111-4111-8111-111111111111",
			Operation:            protocol.HomebrewPolicyOperationV1Upgrade,
			Target:               protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
			TargetSnapshotDigest: digest,
			Creator:              protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: operationServiceString("22222222-2222-4222-8222-222222222222")},
			CreatedAt:            7,
		},
		Counts: command.TargetCounts{Queued: 1, Succeeded: 1, AuthorityRevoked: 1},
		Campaign: &command.CampaignChild{
			CampaignID: "66666666-6666-4666-8666-666666666666", StageNumber: 2, BatchNumber: 3,
		},
		Targets: []command.TargetView{
			{EndpointID: "33333333-3333-4333-8333-333333333333", State: command.TargetQueued},
			{EndpointID: "44444444-4444-4444-8444-444444444444", State: command.TargetSucceeded, AttemptCount: 2, TerminalDisposition: operationServiceString("succeeded"), Manifest: &manifest, OutputSummary: &summary},
			{EndpointID: "55555555-5555-4555-8555-555555555555", State: command.TargetAuthorityRevoked, AttemptCount: 1, TerminalDisposition: &disposition},
		},
	}

	got, err := ownerOperationDetailFromView(view)
	if err != nil {
		t.Fatalf("ownerOperationDetailFromView() error = %v", err)
	}
	if got.State != "active" || got.Operation.Kind != "homebrew-upgrade" || got.Operation.Target != (OwnerOperationPackage{Kind: "formula", Identity: "homebrew/core/sl"}) || got.CreatedAt != 7 {
		t.Fatalf("summary = %#v", got.OwnerOperationSummary)
	}
	if got.TargetCounts != (OwnerOperationTargetCounts{Queued: 1, Succeeded: 1, TargetAuthorityRevoked: 1}) {
		t.Fatalf("target counts = %#v", got.TargetCounts)
	}
	if got.Creator.Kind != "console-user" || got.Creator.UserID == nil || *got.Creator.UserID != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("creator = %#v", got.Creator)
	}
	if got.Campaign == nil || *got.Campaign != (OwnerOperationCampaignChild{CampaignID: "66666666-6666-4666-8666-666666666666", StageNumber: 2, BatchNumber: 3}) {
		t.Fatalf("campaign = %#v", got.Campaign)
	}
	if len(got.Targets) != 3 || got.Targets[0].TerminalDisposition != nil || got.Targets[1].OutputManifest == nil || got.Targets[1].OutputManifest.Digest != protocol.EncodeOperationDigestV1(manifestDigest) || got.Targets[1].OutputManifest.ChunkCount != 1 || got.Targets[2].TerminalDisposition == nil || *got.Targets[2].TerminalDisposition != disposition {
		t.Fatalf("targets = %#v", got.Targets)
	}
	if got.Targets[1].OutputSummary == nil || got.Targets[1].OutputSummary.Termination != "succeeded" || len(got.Targets[1].OutputSummary.StdoutCategories) != 1 || got.Targets[1].OutputSummary.StdoutCategories[0] != "progress-upgrade" {
		t.Fatalf("output summary = %#v", got.Targets[1].OutputSummary)
	}
}

func TestOwnerOperationTargetProjectionEncodesEmptyOutputCategoriesAsArrays(t *testing.T) {
	t.Parallel()
	target, err := ownerOperationTargetFromView(command.TargetView{
		EndpointID: "33333333-3333-4333-8333-333333333333",
		State:      command.TargetSucceeded,
		OutputSummary: &protocol.OperationOutputSummaryV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputSummaryV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Termination:     "succeeded",
		},
	})
	if err != nil {
		t.Fatalf("ownerOperationTargetFromView() error = %v", err)
	}
	encoded, err := json.Marshal(target.OutputSummary)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"stdoutCategories":[],"stderrCategories":[],"termination":"succeeded"}`
	if string(encoded) != want {
		t.Fatalf("output summary JSON = %s, want %s", encoded, want)
	}
}

func TestOwnerOperationCampaignValidationIsClosed(t *testing.T) {
	t.Parallel()
	valid := OwnerOperationCampaignChild{CampaignID: "66666666-6666-4666-8666-666666666666", StageNumber: 1, BatchNumber: 1}
	if !validOwnerOperationCampaign(nil) || !validOwnerOperationCampaign(&valid) {
		t.Fatal("valid campaign relation was rejected")
	}
	for _, value := range []OwnerOperationCampaignChild{
		{CampaignID: "not-a-uuid", StageNumber: 1, BatchNumber: 1},
		{CampaignID: valid.CampaignID, BatchNumber: 1},
		{CampaignID: valid.CampaignID, StageNumber: 1},
	} {
		if validOwnerOperationCampaign(&value) {
			t.Fatalf("invalid campaign relation accepted: %#v", value)
		}
	}
	encoded, err := json.Marshal(OwnerOperationSummary{})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(`"campaign"`)) {
		t.Fatalf("direct operation encoded campaign field: %s", encoded)
	}
}

func TestOwnerOperationCreateInputUsesFrozenProtocolTypes(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: authz.GeneralSession}
	input := OwnerOperationCreate{
		Command:            "homebrew-uninstall",
		Target:             OwnerOperationPackage{Kind: "cask", Identity: "homebrew/cask/example"},
		TargetEndpointIDs:  []string{"33333333-3333-4333-8333-333333333333"},
		IdempotencyDigest:  bytes.Repeat([]byte{0x31}, int(protocol.OperationCommandDigestBytes)),
		RequestFingerprint: bytes.Repeat([]byte{0x32}, int(protocol.OperationCommandDigestBytes)),
	}

	got, err := ownerOperationCreateInput(session, input)
	if err != nil {
		t.Fatalf("ownerOperationCreateInput() error = %v", err)
	}
	if got.OwnerUserID != session.UserID || got.SessionID != session.ID || got.Operation != protocol.HomebrewPolicyOperationV1Uninstall || got.Target != (protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: "homebrew/cask/example"}) || !bytes.Equal(got.IdempotencyDigest, input.IdempotencyDigest) || !bytes.Equal(got.RequestFingerprint, input.RequestFingerprint) {
		t.Fatalf("command input = %#v", got)
	}
}

func TestOwnerOperationAdapterClassifiesCommandErrors(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		in   error
		want error
	}{
		{name: "forbidden", in: command.ErrForbidden, want: ErrOwnerOperationForbidden},
		{name: "endpoint authority unavailable is opaque", in: command.ErrUnauthorized, want: ErrOwnerOperationNotFound},
		{name: "operation unavailable", in: command.ErrNotFound, want: ErrOwnerOperationNotFound},
		{name: "invalid", in: command.ErrInvalid, want: ErrOwnerOperationInvalid},
		{name: "conflict", in: command.ErrConflict, want: ErrOwnerOperationConflict},
		{name: "dependency stays dependency", in: command.ErrUnavailable, want: command.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := classifyOwnerOperationCommandError(errors.Join(errors.New("context"), test.in))
			if !errors.Is(got, test.want) {
				t.Fatalf("classifyOwnerOperationCommandError() = %v, want errors.Is(_, %v)", got, test.want)
			}
		})
	}
}

func TestOwnerOperationAggregateStateMapsClosedTargetCounts(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		counts  command.TargetCounts
		want    string
		wantErr error
	}{
		{name: "nonterminal target keeps operation active", counts: command.TargetCounts{Queued: 1, Succeeded: 2}, want: "active"},
		{name: "all cancelled is cancelled", counts: command.TargetCounts{Cancelled: 3}, want: "cancelled"},
		{name: "completed targets are terminal", counts: command.TargetCounts{Succeeded: 1, Failed: 1, Expired: 1, AuthorityRevoked: 1}, want: "terminal"},
		{name: "empty count set is unavailable", counts: command.TargetCounts{}, wantErr: command.ErrUnavailable},
		{name: "negative persisted count is unavailable", counts: command.TargetCounts{Queued: -1}, wantErr: command.ErrUnavailable},
		{name: "protocol target bound is enforced", counts: command.TargetCounts{Queued: int64(protocol.OperationCommandOperationTargets) + 1}, wantErr: command.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := ownerOperationAggregateState(test.counts)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("ownerOperationAggregateState() error = %v, want errors.Is(_, %v)", err, test.wantErr)
			}
			if got != test.want {
				t.Fatalf("ownerOperationAggregateState() = %q, want %q", got, test.want)
			}
		})
	}
}

func operationServiceDigest(value byte) string {
	return protocol.EncodeOperationDigestV1([32]byte(bytes.Repeat([]byte{value}, 32)))
}

func operationServiceString(value string) *string { return &value }

func TestOwnerOperationTargetProjectsOnlyCurrentOfferWaits(t *testing.T) {
	for _, reason := range []string{"missing-bottle", "policy-unavailable"} {
		got, err := ownerOperationTargetFromView(command.TargetView{EndpointID: "33333333-3333-4333-8333-333333333333", State: command.TargetQueued, OfferBlockReason: &reason})
		if err != nil || !validOwnerOperationTarget(got) || got.OfferBlockReason == nil || *got.OfferBlockReason != reason || got.TerminalDisposition != nil {
			t.Fatalf("offer wait projection = %+v: %v", got, err)
		}
		got.State = "running"
		if validOwnerOperationTarget(got) {
			t.Error("running target cannot be waiting for an offer")
		}
		got.State = "queued"
		got.OfferBlockReason = operationServiceString("unknown")
		if validOwnerOperationTarget(got) {
			t.Error("accepted unknown wait reason")
		}
	}
}
