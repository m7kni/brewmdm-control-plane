package declarative

import "testing"

func TestDeclarationsTokenIsOrderIndependentAndSensitiveToServerToken(t *testing.T) {
	t.Parallel()
	items := []Item{
		{Identifier: "com.example.beta", ServerToken: "token-b"},
		{Identifier: "com.example.alpha", ServerToken: "token-a"},
		{Identifier: "com.example.gamma", ServerToken: "token-c"},
	}
	reordered := []Item{items[2], items[0], items[1]}

	got := DeclarationsToken(items)
	const want = "9196759963b0c7e7f3f9c9cc9bac03281d4a02797fbfc0c07fa953969cafb076"
	if got != want {
		t.Fatalf("DeclarationsToken() = %s, want %s", got, want)
	}
	if got != DeclarationsToken(reordered) {
		t.Fatal("DeclarationsToken changed when item order changed")
	}

	changed := append([]Item(nil), items...)
	changed[1].ServerToken = "changed-token"
	if got == DeclarationsToken(changed) {
		t.Fatal("DeclarationsToken did not change when a server token changed")
	}
}
