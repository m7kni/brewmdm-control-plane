package rotation_test

import (
	"testing"
)

func TestProcessedFailedRotationAcknowledgementReplayIsInert(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	receipt, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	if reply := x.deliver(x.queue); reply.Command == nil {
		t.Fatal("rotation not delivered")
	}
	// A same-key answer is a processed failure, not an expired/parked result.
	reply := map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(oldPRK))}}
	x.answer(receipt.CommandUUID.String(), "Acknowledged", reply)
	if x.rotationState(receipt.RotationID) != "failed" || x.verdict().AnomalyOpen {
		t.Fatal("same-key result did not settle normally")
	}
	x.answer(receipt.CommandUUID.String(), "Acknowledged", reply)
	if x.verdict().AnomalyOpen {
		t.Fatal("processed failed rotation replay raised a false anomaly")
	}
}
