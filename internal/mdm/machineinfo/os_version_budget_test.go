package machineinfo

import "testing"

func TestMaximumOSVersionBytesIsTheVersionedBudget(t *testing.T) {
	v, err := NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	n, err := v.MaximumOSVersionBytes()
	if err != nil || n != v.limits.OSVersionBytes || n <= 0 {
		t.Fatalf("OS version budget=%d err=%v", n, err)
	}
	if budget, err := OSVersionBudget(); err != nil || budget != n {
		t.Fatalf("package budget=%d err=%v", budget, err)
	}
	var unready *Verifier
	if n, err := unready.MaximumOSVersionBytes(); err == nil || n != 0 {
		t.Fatal("unready verifier exposed a budget")
	}
}
