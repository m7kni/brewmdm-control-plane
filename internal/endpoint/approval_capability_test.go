package endpoint

import "testing"

func TestApprovalCapabilityIsSingleUse(t *testing.T) {
	capability := &approvalCapability{}
	if !capability.consume() {
		t.Fatal("first capability use was rejected")
	}
	if capability.consume() {
		t.Fatal("capability was reusable")
	}
}
