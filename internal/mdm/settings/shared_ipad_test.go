package settings

import (
	"errors"
	"fmt"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func sharedInt(value int64) *int64 { return &value }

func sharedBool(value bool) *bool { return &value }

func TestValidRequestBoundsSharedIPadRequests(t *testing.T) {
	for name, r := range map[string]Request{
		"quota and users":          {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{QuotaSizeMegabytes: sharedInt(4096), ResidentUsers: sharedInt(8)}},
		"timeouts at minimum":      {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{UserSessionTimeoutSeconds: sharedInt(30), TemporarySessionTimeoutSeconds: sharedInt(30)}},
		"timeouts removed":         {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{UserSessionTimeoutSeconds: sharedInt(0), TemporarySessionTimeoutSeconds: sharedInt(0)}},
		"temporary only":           {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{TemporarySessionOnly: sharedBool(true)}},
		"domains":                  {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ManagedAppleAccountDomains: []string{"school.example", "staff.school.example"}}},
		"grace zero":               {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{OnlineAuthenticationGracePeriodDays: sharedInt(0)}},
		"skip language":            {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{SkipLanguageAndLocaleSetup: sharedBool(false)}},
		"passcode policy":          {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{PasscodeLockGracePeriodSeconds: sharedInt(0), AutoLockTimeSeconds: sharedInt(120)}},
		"passcode grace maximum":   {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{PasscodeLockGracePeriodSeconds: sharedInt(14400)}},
		"log out":                  {Command: CommandLogOutUser},
		"delete one user":          {Command: CommandDeleteUser, UserName: "student@school.example", ForceDeletion: sharedBool(false)},
		"delete all users, forced": {Command: CommandDeleteUser, DeleteAllUsers: sharedBool(true), ForceDeletion: sharedBool(true)},
	} {
		if !ValidRequest(r) {
			t.Errorf("%s: refused %+v", name, r)
		}
	}
	for name, r := range map[string]Request{
		"no setting":                    {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{}},
		"missing object":                {Command: CommandSettings, Item: ItemSharedDeviceConfiguration},
		"object on another item":        {Command: CommandSettings, Item: ItemDataRoaming, Enabled: sharedBool(true), SharedDevice: &SharedDevice{ResidentUsers: sharedInt(2)}},
		"quota zero":                    {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{QuotaSizeMegabytes: sharedInt(0)}},
		"users negative":                {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ResidentUsers: sharedInt(-1)}},
		"users above 32-bit":            {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ResidentUsers: sharedInt(2147483648)}},
		"timeout below minimum":         {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{UserSessionTimeoutSeconds: sharedInt(29)}},
		"temporary timeout below":       {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{TemporarySessionTimeoutSeconds: sharedInt(1)}},
		"auto-lock below minimum":       {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{AutoLockTimeSeconds: sharedInt(119)}},
		"auto-lock zero":                {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{AutoLockTimeSeconds: sharedInt(0)}},
		"passcode grace above maximum":  {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{PasscodeLockGracePeriodSeconds: sharedInt(14401)}},
		"passcode grace negative":       {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{PasscodeLockGracePeriodSeconds: sharedInt(-1)}},
		"empty domain list":             {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ManagedAppleAccountDomains: []string{}}},
		"single-label domain":           {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ManagedAppleAccountDomains: []string{"localhost"}}},
		"domain with scheme":            {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ManagedAppleAccountDomains: []string{"https://school.example"}}},
		"duplicate domain, any case":    {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ManagedAppleAccountDomains: []string{"school.example", "School.Example"}}},
		"log out with a user":           {Command: CommandLogOutUser, UserName: "student@school.example"},
		"delete without force choice":   {Command: CommandDeleteUser, UserName: "student@school.example"},
		"delete without a user":         {Command: CommandDeleteUser, ForceDeletion: sharedBool(false)},
		"delete one and all":            {Command: CommandDeleteUser, UserName: "student@school.example", DeleteAllUsers: sharedBool(true), ForceDeletion: sharedBool(false)},
		"delete all false":              {Command: CommandDeleteUser, DeleteAllUsers: sharedBool(false), ForceDeletion: sharedBool(false)},
		"user name with space":          {Command: CommandDeleteUser, UserName: " student@school.example", ForceDeletion: sharedBool(false)},
		"user name with control":        {Command: CommandDeleteUser, UserName: "student\n@school.example", ForceDeletion: sharedBool(false)},
		"user fields on another kind":   {Command: CommandClearRestrictionsPassword, Confirmation: "x", UserName: "student@school.example"},
		"Shared iPad item as a command": {Command: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ResidentUsers: sharedInt(2)}},
	} {
		if ValidRequest(r) {
			t.Errorf("%s: admitted %+v", name, r)
		}
	}
}

func TestSharedIPadCommandFieldsSendOnlyTheChosenKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		request Request
		want    string
	}{
		"configuration": {Request{Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{
			QuotaSizeMegabytes: sharedInt(4096), ResidentUsers: sharedInt(8), UserSessionTimeoutSeconds: sharedInt(0), TemporarySessionTimeoutSeconds: sharedInt(600),
			TemporarySessionOnly: sharedBool(false), ManagedAppleAccountDomains: []string{"school.example"}, OnlineAuthenticationGracePeriodDays: sharedInt(7),
			SkipLanguageAndLocaleSetup: sharedBool(true), PasscodeLockGracePeriodSeconds: sharedInt(300), AutoLockTimeSeconds: sharedInt(120),
		}}, "map[RequestType:Settings Settings:[map[Item:SharedDeviceConfiguration ManagedAppleIDDefaultDomains:[school.example] OnlineAuthenticationGracePeriod:7 PasscodePolicy:map[AutoLockTime:120 PasscodeLockGracePeriod:300] QuotaSize:4096 ResidentUsers:8 SkipLanguageAndLocaleSetupForNewUsers:true TemporarySessionOnly:false TemporarySessionTimeout:600 UserSessionTimeout:0]]]"},
		"turn off authenticated guest mode": {Request{Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{AuthenticatedTemporarySession: &AuthenticatedTemporarySession{Enabled: false}}}, "map[RequestType:Settings Settings:[map[AuthenticatedTemporarySession:map[Enabled:false] Item:SharedDeviceConfiguration]]]"},
		"one key":                           {Request{Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ResidentUsers: sharedInt(2)}}, "map[RequestType:Settings Settings:[map[Item:SharedDeviceConfiguration ResidentUsers:2]]]"},
		"log out":                           {Request{Command: CommandLogOutUser}, "map[RequestType:LogOutUser]"},
		"delete one user":                   {Request{Command: CommandDeleteUser, UserName: "student@school.example", ForceDeletion: sharedBool(false)}, "map[ForceDeletion:false RequestType:DeleteUser UserName:student@school.example]"},
		"delete all":                        {Request{Command: CommandDeleteUser, DeleteAllUsers: sharedBool(true), ForceDeletion: sharedBool(true)}, "map[DeleteAllUsers:true ForceDeletion:true RequestType:DeleteUser]"},
	} {
		if !ValidRequest(tc.request) {
			t.Fatalf("%s: fixture refused", name)
		}
		if got := fmt.Sprint(CommandFields(tc.request)); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

func TestSharedIPadRequestsNeedASharedIPadAndTheirIPadOSVersion(t *testing.T) {
	shared := schema.Target{OS: "iOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "ios", ModelFamily: "iPad", SupervisionKnown: true, Supervised: true, ADE: true, SharedIPad: true}
	const allRights = 8191
	requests := map[string]Request{
		"configuration": {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ResidentUsers: sharedInt(4), AutoLockTimeSeconds: sharedInt(300)}},
		"log out":       {Command: CommandLogOutUser},
		"delete one":    {Command: CommandDeleteUser, UserName: "student@school.example", ForceDeletion: sharedBool(false)},
		"delete all":    {Command: CommandDeleteUser, DeleteAllUsers: sharedBool(true), ForceDeletion: sharedBool(false)},
	}
	for name, r := range requests {
		if err := EligibleRequest(r, shared, allRights); err != nil {
			t.Errorf("%s on a Shared iPad: %v", name, err)
		}
		// Apple sends these only to a Shared iPad: an ordinary supervised
		// iPad, and the user channel, refuse each one.
		ordinary := shared
		ordinary.SharedIPad = false
		userChannel := shared
		userChannel.Channel, userChannel.Scope = "user", "user"
		for label, target := range map[string]schema.Target{"ordinary iPad": ordinary, "user channel": userChannel} {
			if err := EligibleRequest(r, target, allRights); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s on %s: err=%v, want ErrInvalid", name, label, err)
			}
		}
	}
	// Each key needs the iPadOS version that introduced it.
	old := shared
	old.OSVersion = "16.1"
	for name, r := range map[string]Request{
		"passcode policy (17.0)": {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{AutoLockTimeSeconds: sharedInt(300)}},
		"skip language (16.2)":   {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{SkipLanguageAndLocaleSetup: sharedBool(true)}},
	} {
		if err := EligibleRequest(r, old, allRights); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s on iPadOS 16.1: err=%v, want ErrInvalid", name, err)
		}
	}
	for name, r := range map[string]Request{
		"domains (16.0)":         {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ManagedAppleAccountDomains: []string{"school.example"}}},
		"session timeout (14.5)": {Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{UserSessionTimeoutSeconds: sharedInt(600)}},
	} {
		if err := EligibleRequest(r, old, allRights); err != nil {
			t.Errorf("%s on iPadOS 16.1: %v", name, err)
		}
	}
	ancient := shared
	ancient.OSVersion = "13.7"
	if err := EligibleRequest(Request{Command: CommandDeleteUser, DeleteAllUsers: sharedBool(true), ForceDeletion: sharedBool(false)}, ancient, allRights); !errors.Is(err, ErrInvalid) {
		t.Errorf("DeleteAllUsers on iPadOS 13.7: err=%v, want ErrInvalid", err)
	}
	if err := EligibleRequest(Request{Command: CommandDeleteUser, UserName: "student@school.example", ForceDeletion: sharedBool(false)}, ancient, allRights); err != nil {
		t.Errorf("one-user DeleteUser on iPadOS 13.7: %v", err)
	}
	// The Settings item needs AllowSettings; LogOutUser and DeleteUser need no right.
	if err := Eligible(ItemSharedDeviceConfiguration, shared, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("configuration without AllowSettings: err=%v, want ErrInvalid", err)
	}
	for _, kind := range []string{CommandLogOutUser, CommandDeleteUser} {
		if err := Eligible(kind, shared, 0); err != nil {
			t.Errorf("%s with no rights: %v", kind, err)
		}
	}
	if IsSettingsItem(CommandLogOutUser) || IsSettingsItem(CommandDeleteUser) || !IsSettingsItem(ItemSharedDeviceConfiguration) {
		t.Error("LogOutUser and DeleteUser must stay administrative commands, the configuration a Settings item")
	}
}

func TestEnqueueCopiesSharedIPadValues(t *testing.T) {
	domains := []string{"school.example"}
	users := sharedInt(4)
	guest := &AuthenticatedTemporarySession{Enabled: true, UseManagedAccountPasswordAsDevicePasscode: sharedBool(false)}
	r := Request{Command: CommandSettings, Item: ItemSharedDeviceConfiguration, SharedDevice: &SharedDevice{ResidentUsers: users, ManagedAppleAccountDomains: domains, AuthenticatedTemporarySession: guest}}
	copied := r.cloneSharedIPadValues()
	*users, domains[0] = 9, "other.example"
	guest.Enabled, *guest.UseManagedAccountPasswordAsDevicePasscode = false, true
	if got := copied.SharedDevice.AuthenticatedTemporarySession; !got.Enabled || *got.UseManagedAccountPasswordAsDevicePasscode {
		t.Fatal("guest setting shares caller storage")
	}
	if *copied.SharedDevice.ResidentUsers != 4 || copied.SharedDevice.ManagedAppleAccountDomains[0] != "school.example" {
		t.Fatalf("copy shares caller storage: %+v", copied.SharedDevice)
	}
}
