package appconfig

import "testing"

func TestDictionaryAppleDoctypeSource(t *testing.T) {
	t.Parallel()
	const plist = `<plist version="1.0"><dict><key>label</key><string>{{device_name}}</string></dict></plist>`
	const systemID = `"http://www.apple.com/DTDs/PropertyList-1.0.dtd"`

	t.Run("misplaced-comment", func(t *testing.T) {
		// XML 1.0 productions 28 and 75 require whitespace here, not a comment.
		const document = `<!DOCTYPE plist <!--fixture--> PUBLIC "-//Apple//DTD PLIST 1.0//EN" ` + systemID + `>` + plist
		got, err := dictionary(document, uint64(len(document)))
		if !fixedRefusal(err) || got != nil {
			t.Fatal("misplaced comment in the doctype was not refused without values")
		}
	})

	t.Run("system-identifier", func(t *testing.T) {
		const document = `<!DOCTYPE plist SYSTEM ` + systemID + `>` + plist
		got, err := dictionary(document, uint64(len(document)))
		if err != nil || string(got) != plist {
			t.Fatal("Apple SYSTEM doctype rejected or dictionary changed")
		}
	})
}
