package declarative

import "testing"

func TestCarriesSoftware(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, declarationType, payload string
		want                           bool
	}{
		{"background task", "com.apple.configuration.services.background-tasks", `{"TaskType":"com.example.task"}`, true},
		{"data asset", "com.apple.asset.data", `{"Reference":{"ContentType":"application/zip"}}`, true},
		{"package", "com.apple.configuration.package", `{"ManifestURL":"https://apps.example.test/m.plist"}`, true},
		{"app by manifest", "com.apple.configuration.app.managed", `{"ManifestURL":"https://apps.example.test/m.plist"}`, true},
		{"app that cannot be read", "com.apple.configuration.app.managed", `[]`, true},
		{"app from the App Store", "com.apple.configuration.app.managed", `{"AppStoreID":"123456789"}`, false},
		{"passcode", "com.apple.configuration.passcode.settings", `{"RequirePasscode":true}`, false},
		{"activation", "com.apple.activation.simple", `{"StandardConfigurations":[]}`, false},
	} {
		if got := carriesSoftware(test.declarationType, []byte(test.payload)); got != test.want {
			t.Errorf("%s: carriesSoftware = %v, want %v", test.name, got, test.want)
		}
	}
}
