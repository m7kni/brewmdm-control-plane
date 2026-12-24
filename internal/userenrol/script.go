package userenrol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"regexp"
	"text/template"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

// AgentPackageName is the file name the page gives the agent package; the setup
// script looks for it beside itself.
const AgentPackageName = "BrewMDM-Agent.pkg"

// AgentSetupName is the file name of the setup script.
const AgentSetupName = "brewmdm-setup.sh"

// Every value spliced into the script is matched here first, so none can leave
// its single quotes.
var (
	scriptOrigin     = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
	scriptCapability = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// The script stages the agent's configuration and the one-use authorisation as
// the agent reads them (root-owned, the authorisation in a 0700 directory), then
// installs the verified package, which hands the authorisation to the agent. The
// configuration names a token file, so the agent claims with it directly and
// needs no signed prepare (#4331). The authorisation is in the file, never in an argument: printf is a
// shell builtin. It changes nothing until the package beside it has the digest
// the server published, and removes itself once the agent is installed.
var agentSetupTemplate = template.Must(template.New("agent-setup").Parse(`#!/bin/sh
# BrewMDM agent setup for one Mac. It can be used once, until {{.ExpiresAt}}.
# Run it with: sudo /bin/sh {{.SetupName}}
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
if [ "$(id -u)" -ne 0 ]; then
    echo "Run this with sudo: sudo /bin/sh $0" >&2
    exit 1
fi
if [ -e /private/etc/brewmdm/enrollment.v1.json ]; then
    echo "This Mac already has a BrewMDM agent configuration. Nothing was changed." >&2
    exit 1
fi
directory=$(cd "$(dirname "$0")" && pwd -P)
package="$directory/{{.PackageName}}"
if [ ! -f "$package" ]; then
    echo "Download {{.PackageName}} from the enrolment page into $directory first." >&2
    exit 1
fi
work=$(mktemp -d /private/var/root/brewmdm-setup.XXXXXX)
trap 'rm -rf "$work"' EXIT
cp "$package" "$work/agent.pkg"
digest=$(shasum -a 256 "$work/agent.pkg" | cut -d ' ' -f 1)
if [ "$digest" != '{{.PackageSHA256}}' ]; then
    echo "{{.PackageName}} is not the package your organisation published. Download it again." >&2
    exit 1
fi
name=$(scutil --get ComputerName 2>/dev/null | LC_ALL=C tr -cd 'A-Za-z0-9 ._-' | cut -c 1-48)
serial=$(ioreg -c IOPlatformExpertDevice -d 2 | awk -F '"' '/IOPlatformSerialNumber/ {print $4}' | LC_ALL=C tr -cd 'A-Za-z0-9')
name="${name:-Mac} ${serial}"
umask 022
install -d -o root -g wheel -m 0755 /private/etc/brewmdm
printf '{"origin":"%s","proposedDeviceName":"%s","proposedPlacement":null,"enrollmentTokenSource":"file"}' \
    '{{.Origin}}' "$name" > "$work/enrollment.v1.json"
umask 077
install -d -o root -g wheel -m 0700 /private/var/db/brewmdm-bootstrap
printf '%s' '{{.Capability}}' > "$work/pre-authorisation.v1"
install -o root -g wheel -m 0600 "$work/pre-authorisation.v1" /private/var/db/brewmdm-bootstrap/pre-authorisation.v1
install -o root -g wheel -m 0644 "$work/enrollment.v1.json" /private/etc/brewmdm/enrollment.v1.json
if ! installer -pkg "$work/agent.pkg" -target /; then
    rm -f /private/var/db/brewmdm-bootstrap/pre-authorisation.v1 /private/etc/brewmdm/enrollment.v1.json
    echo "The agent could not be installed. Sign in on the enrolment page again for a new setup file." >&2
    exit 1
fi
rm -f "$0"
echo "The BrewMDM agent is installed. This Mac finishes enrolling on its own."
`))

func agentSetupScript(origin string, minted endpoint.UserSignInAuthorization, offered update.InstallPackage) ([]byte, error) {
	if !scriptOrigin.MatchString(origin) || !scriptCapability.MatchString(minted.Capability) {
		return nil, errors.New("agent setup inputs are invalid")
	}
	var output bytes.Buffer
	if err := agentSetupTemplate.Execute(&output, map[string]string{
		"ExpiresAt": minted.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"), "SetupName": AgentSetupName, "PackageName": AgentPackageName,
		"PackageSHA256": hex.EncodeToString(offered.SHA256[:]), "Origin": origin, "Capability": minted.Capability,
	}); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
