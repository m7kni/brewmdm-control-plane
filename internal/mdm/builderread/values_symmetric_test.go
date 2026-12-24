package builderread

import "testing"

func TestDiffPayloadsWithValuesMasksBothContainerSides(t *testing.T) {
	for _, pair := range [][2]string{
		{`{"List":["[masked]"]}`, `{"List":["visible","change"]}`},
		{`{"Declarations":[]}`, `{"Declarations":["` + inlineItem(`{"Type":"x","Payload":{"Host":"visible.example"}}`) + `"]}`},
	} {
		changes, truncated, err := DiffPayloadsWithValues([]byte(pair[0]), []byte(pair[1]), "com.apple.declarations", ownerMasking, 1<<20)
		if err != nil || truncated || len(changes) != 1 || changes[0].Masked || string(changes[0].To) == "null" {
			t.Error("nonsecret container change must remain visible")
		}
	}
	for _, member := range []string{
		`{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"fixture-data"}`,
		`{"PayloadType":"com.apple.declarations","Declarations":["` + inlineItem(`{"Payload":{"Password":"fixture-data"}}`) + `"]}`,
	} {
		for _, other := range []string{`[{"PayloadType":"com.apple.wifi.managed","PayloadContent":"fixture-data","Declarations":["opaque"]}]`, `[]`} {
			for _, reverse := range []bool{false, true} {
				from, to := `{"List":[`+member+`]}`, `{"List":`+other+`}`
				if reverse {
					from, to = to, from
				}
				changes, truncated, err := DiffPayloadsWithValues([]byte(from), []byte(to), "", ownerMasking, 1<<20)
				if err != nil || truncated || len(changes) != 1 {
					t.Fatal("container diff failed")
				}
				if !changes[0].Masked || string(changes[0].From) != "null" || string(changes[0].To) != "null" {
					t.Error("both container sides must be withheld")
				}
			}
		}
	}
}
