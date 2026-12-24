package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSupportGatesPreserveIndependentOverridesAndEmptyScopes(t *testing.T) {
	const source = `payload:
  supportedOS:
    iOS:
      supervised: true
      requiresdep: true
      sharedipad:
        mode: forbidden
        devicechannel: true
        userchannel: false
        allowed-scopes: [system]
payloadkeys:
- key: Override
  supportedOS:
    iOS:
      supervised: false
      requiresdep: false
      sharedipad:
        mode: allowed
        devicechannel: false
        userchannel: true
        allowed-scopes: []
  subkeys:
  - key: Inherited
- key: SupervisionOnly
  supportedOS:
    iOS:
      requiresdep: false
- key: ADEOnly
  supportedOS:
    iOS:
      supervised: false
`
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(source), &doc); err != nil {
		t.Fatal(err)
	}
	parent := supportFor(mapping(doc.Content[0], "payload"))
	keys := collectKeys(families[0], "Example", "", mapping(doc.Content[0], "payloadkeys"), parent, map[*yaml.Node]bool{})
	if len(keys) != 4 {
		t.Fatalf("keys=%d", len(keys))
	}
	for _, key := range keys[:2] {
		rule := key.support[0]
		if rule.supervised == nil || *rule.supervised || rule.requiresADE == nil || *rule.requiresADE || rule.sharedIPadMode != "allowed" || rule.sharedIPadDeviceChannel == nil || *rule.sharedIPadDeviceChannel || rule.sharedIPadUserChannel == nil || !*rule.sharedIPadUserChannel || rule.sharedIPadAllowedScopes == nil || len(rule.sharedIPadAllowedScopes) != 0 {
			t.Fatalf("lost explicit overrides: %+v", rule)
		}
	}
	supervision, ade := keys[2].support[0], keys[3].support[0]
	if !*supervision.supervised || *supervision.requiresADE || *ade.supervised || !*ade.requiresADE {
		t.Fatal("supervision and ADE were conflated")
	}
	if !*parent[0].supervised || !*parent[0].requiresADE || !reflect.DeepEqual(parent[0].sharedIPadAllowedScopes, []string{"system"}) {
		t.Fatal("merge mutated parent")
	}
	rendered, err := render("fixture", keys, map[string]int64{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Supervised: ptr(false)", "RequiresADE: ptr(false)", `SharedIPadMode: "allowed"`, "SharedIPadAllowedScopes: []string{}"} {
		if !bytes.Contains(rendered, []byte(want)) {
			t.Fatalf("render dropped %s", want)
		}
	}
	encoded, err := json.Marshal(editorSupport(keys[0].support))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"Supervised":false`, `"RequiresADE":false`, `"SharedIPadDeviceChannel":false`, `"SharedIPadUserChannel":true`, `"SharedIPadAllowedScopes":[]`} {
		if !bytes.Contains(encoded, []byte(want)) {
			t.Fatalf("editor dropped %s: %s", want, encoded)
		}
	}
}
