#!/usr/bin/env bash
# The steps of external-ca-proof.md, one command each. Read that page first: it
# has the order, the expected output and the clean-up.
# Credentials are read from files and sent on file descriptors. No command puts
# a secret in an argument or prints one. The only secret kept is the enrolment
# profile, which "mint" saves for the VM and "forget-profile" removes.
# Bash does not apply "set -e" inside "$(...)" or to a function tested by "if"
# or "||", so a caller that needs an answer says what happens without one. jq
# forgets an error in any input but the last, so lists are read whole, with -s.
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "$0")" && pwd)
package=$here/../../internal/mdm/enrolissuer
ca_name=brewmdm-lab-ca
ca_display_name='Lab device CA'
issuer=/api/v1/mdm/enrolment-issuer
# The lab CA may be the issuer for this long. No other device may be able to
# renew before then.
proof_hours=24

fail() { printf 'external CA proof: %s\n' "$1" >&2; exit 1; }

: "${BREWMDM_PROOF_ORIGIN:?the console origin, https://...}"
: "${BREWMDM_PROOF_CREDENTIAL:?the path of the agent credential file}"
: "${BREWMDM_PROOF_ACCESS_ENV:?the path of the Cloudflare Access env file}"
: "${BREWMDM_PROOF_HOST:?the ssh name of the Docker host}"
: "${BREWMDM_PROOF_STATE:?a private directory for this proof}"
network=${BREWMDM_PROOF_NETWORK:-brewmdm-preprod_egress}
control_plane=${BREWMDM_PROOF_CONTROL_PLANE:-brewmdm-preprod-control-plane}
state=$BREWMDM_PROOF_STATE
mkdir -p -- "$state"

access_value() { sed -n "s/^$1=//p" "$BREWMDM_PROOF_ACCESS_ENV" | tr -d "\"'[:space:]"; }

headers() {
  printf 'Authorization: Bearer %s\n' "$(tr -d '[:space:]' <"$BREWMDM_PROOF_CREDENTIAL")"
  printf 'CF-Access-Client-Id: %s\n' "$(access_value CF_ACCESS_CLIENT_ID)"
  printf 'CF-Access-Client-Secret: %s\n' "$(access_value CF_ACCESS_CLIENT_SECRET)"
}

# call METHOD PATH prints the answer's body, and stops unless it is a 2xx. POST
# and PUT send standard input as JSON. keyed_call adds a new Idempotency-Key.
call() {
  local method=$1 path=$2 answer code
  shift 2
  case $method in
    POST | PUT) set -- "$@" --header 'Content-Type: application/json' --data-binary @- ;;
    DELETE) set -- "$@" --header 'Content-Type: application/json' ;;
  esac
  answer=$(curl -q --silent --show-error --max-time 60 --request "$method" --header @<(headers) \
    --write-out '\n%{http_code}' "$@" "$BREWMDM_PROOF_ORIGIN$path") || fail "$method $path: no answer"
  code=${answer##*$'\n'}
  case $code in
    2??) printf '%s\n' "${answer%$'\n'*}" ;;
    *) fail "$method $path: HTTP $code" ;;
  esac
}
keyed_call() {
  local key
  key=$(openssl rand -hex 16) || fail 'no idempotency key'
  call "$@" --header "Idempotency-Key: ca-proof-$key"
}

# remote runs a script from standard input as root on the Docker host.
remote() {
  {
    printf 'set -euo pipefail\n'
    printf '%s=%q\n' ca_name "$ca_name" network "$network" control_plane "$control_plane"
    cat
  } | ssh -T "$BREWMDM_PROOF_HOST" sudo bash -s
}

enrolment() {
  [ -s "$state/enrolment" ] || fail 'run "find" first'
  cat "$state/enrolment"
}

# every PATH KEY prints each item of a paged list, one JSON object a line. It
# fails unless it read every page.
every() {
  local path=$1 key=$2 page cursor='' join='?'
  case $path in *\?*) join='&' ;; esac
  while :; do
    page=$(call GET "$path${cursor:+${join}cursor=$cursor}") || exit 1
    jq -e --arg key "$key" '.[$key] | arrays' <<<"$page" >/dev/null || fail "$path: the list is unreadable"
    jq -c --arg key "$key" '.[$key][]' <<<"$page" || exit 1
    cursor=$(jq -r '.nextCursor // empty' <<<"$page") || exit 1
    [ -n "$cursor" ] || break
  done
}

# matched_enrolments prints the enrolments of the Macs that are matched to
# their agent. The enrolment list leaves those out.
matched_enrolments() {
  local macs id status answer
  macs=$(every /api/v1/devices items | jq -rs '.[] | select(.mdmEnrolment != null) | "\(.id) \(.mdmEnrolment.status)"') || exit 1
  while read -r id status; do
    [ -n "$id" ] || continue
    [ "$status" != ambiguous ] || fail 'a Mac is matched to more than one enrolment: resolve that first'
    answer=$(call GET "/api/v1/devices/$id/mdm") || exit 1
    jq -e '.mdm.declarative.channels | arrays' <<<"$answer" >/dev/null || fail 'the enrolments of a Mac are unreadable'
    answer=$(jq -r '.mdm.declarative.channels[] | select(.channel == "device") | .enrolmentId' <<<"$answer") || exit 1
    [ -n "$answer" ] || [ "$status" != enrolled ] || fail 'an enrolled Mac shows no enrolment'
    printf '%s\n' "$answer"
  done <<<"$macs"
}

# enrolments prints the detail of every device enrolment that can renew an
# identity now or once the device comes back, one JSON object a line.
enrolments() {
  local ids id detail
  ids=$({
    { every /api/v1/mdm/enrolments enrolments && every '/api/v1/mdm/enrolments?state=disabled' enrolments; } | jq -rs '.[].enrolmentId' &&
      matched_enrolments
  } | sort -u) || exit 1
  for id in $ids; do
    detail=$(call GET "/api/v1/mdm/enrolments/$id") || exit 1
    jq -ce 'select(.enrolment.state | strings)' <<<"$detail" || fail 'an enrolment is unreadable'
  done
}

# issuer_is_built_in answers yes or no, and stops the script when it cannot tell.
issuer_is_built_in() {
  local answer scep
  answer=$(call GET "$issuer") || exit 1
  scep=$(jq -er '.newIdentities.scep' <<<"$answer") || fail 'the issuer status is unreadable'
  [ "$scep" = built-in ] && jq -e '.active == null' <<<"$answer" >/dev/null
}

status() {
  call GET "$issuer" | jq '{newIdentities, draft: .draft.displayName, active: .active.displayName, health}'
}

# may_renew says whether the renewal sweep (IdentityRenewal.Sweep in
# internal/mdm/enrol/identity_renewal.go) could pick an enrolment before $end.
# The sweep takes a device enrolment with a valid identity that expires within
# the renewal window, and tries again a day after an attempt, so a due, pending
# or failed renewal counts whatever its age. An identity it can never replace
# ("unavailable") does not count, unless that is only because the device is
# disabled. Two cases the API does not tell apart count although the sweep may
# leave them: an attested identity, which stays on the built-in CA, and one from
# an external CA in the first half of its life.
# shellcheck disable=SC2016 # $end and $window are jq's.
may_renew='def may_renew: .enrolment.state as $state | .enrolment.enrolmentType as $type | .identity as $identity |
  if $state == "retired" or $state == "checked-out" then false
  elif $type != null and $type != "device" then false
  elif $identity == null or $identity.state == "expired" then false
  elif $identity.state == "unavailable" and $state == "active" then false
  elif $identity.state == "current" or $identity.state == "unavailable" then
    ($identity.expiresAt | sub("\\.[0-9]+"; "") | fromdateiso8601) <= $end + $window
  else true end;
  map(select(may_renew)) | length'

preflight() {
  local days end devices
  issuer_is_built_in || fail 'the built-in CA is not the issuer: this is not the starting state'
  days=$(call GET /api/v1/settings/runtime |
    jq -e '.settings[] | select(.key == "mdm.enrolment.identityRenewalDays") | .value | numbers') || fail 'the renewal window is unreadable'
  end=$(jq -n --argjson hours "$proof_hours" 'now + $hours * 3600 | floor') || exit 1
  devices=$(enrolments | jq -s --argjson end "$end" --argjson window "$((days * 86400))" "$may_renew") || fail 'could not check every enrolment'
  [ "$devices" -eq 0 ] || fail "$devices enrolled device(s) could renew from the lab CA within $proof_hours hours"
  echo "ready: the built-in CA is the issuer, and no enrolled device can renew before $(jq -nr --argjson end "$end" '$end | todate')"
}

ca_up() {
  {
    printf 'image=%q\n' "$(sed -n 's/^const realCAImage = "\(.*\)"$/\1/p' "$package/real_ca_integration_test.go")"
    printf 'start=%q\n' "$(cat "$package/testdata/lab-ca.sh")"
    cat <<'REMOTE'
[ "$(docker inspect --format '{{.State.Running}}' "$control_plane")" = true ]
docker run --detach --name "$ca_name" --network "$network" --memory 256m \
  --tmpfs /home/step:rw,mode=1777,size=16m --entrypoint /bin/bash "$image" -c "$start" >/dev/null
for _ in $(seq 60); do
  if docker exec "$ca_name" curl -fsS -o /dev/null 'http://127.0.0.1:8080/scep/devices?operation=GetCACaps' 2>/dev/null; then
    echo 'the lab CA is up'
    exit 0
  fi
  sleep 1
done
docker logs --tail 20 "$ca_name" >&2
exit 1
REMOTE
  } | remote
}

# ca_private checks that the CA has no published port and that its network holds
# only the control plane and itself, then tries it from this computer.
ca_private() {
  local name result=0
  remote <<'REMOTE'
ports=$(docker port "$ca_name")
[ -z "$ports" ] || { echo 'the lab CA has a published port' >&2; exit 1; }
members=$(docker network inspect --format '{{range .Containers}}{{println .Name}}{{end}}' "$network" | sed '/^$/d' | sort)
[ "$members" = "$(printf '%s\n' "$ca_name" "$control_plane" | sort)" ] || { echo 'other containers share the network' >&2; exit 1; }
echo 'no published port, and only the control plane shares the network'
REMOTE
  name=$(ssh -G "$BREWMDM_PROOF_HOST" | sed -n 's/^hostname //p')
  curl -q --silent --output /dev/null --max-time 5 "http://$name:8080/" || result=$?
  # 7 is a refused connection and 28 a timeout. Anything else proves nothing.
  case $result in
    7 | 28) echo 'the Docker host does not answer on the CA port' ;;
    *) fail "the CA port check from this computer ended with curl exit $result" ;;
  esac
}

configure() {
  local draft
  remote <<<'docker exec "$ca_name" cat /home/step/chain.pem' >"$state/chain.pem"
  draft=$(remote <<<'docker exec "$ca_name" cat /home/step/challenge' |
    jq -Rs --rawfile chain "$state/chain.pem" --arg url "http://$ca_name:8080/scep/devices" \
      --arg name "$ca_display_name" '{displayName: $name, url: $url, caCertificatesPem: $chain, challenge: .}') || fail 'the lab CA did not give its challenge'
  printf '%s' "$draft" | call PUT "$issuer/external" | jq '{state, displayName, urlHost}'
  call POST "$issuer/external/test" <<<'{}' | jq -e 'select(.result == "ok")' || fail 'the connection test did not pass'
}

# activate checks the other devices again: making the VM takes a while.
activate() {
  preflight
  call POST "$issuer/external/activation" <<<'{}' | jq '{result, state: .issuer.state}'
  call GET "$issuer" | jq -e --arg name "$ca_display_name" '.newIdentities.scep == "external" and .active.displayName == $name' >/dev/null ||
    fail 'the lab CA is not the issuer'
  echo 'the lab CA is the issuer: run "restore" before the time above'
}

mint() {
  keyed_call POST /api/v1/mdm/enrolment-profiles <<<'{"platform":"macOS"}' |
    jq -j .profile | openssl base64 -d -A >"$state/enrol.mobileconfig"
  [ -s "$state/enrol.mobileconfig" ] || fail 'no profile came back'
  echo "single-use profile, valid for 15 minutes: $state/enrol.mobileconfig"
}

# find_enrolment reads the VM's serial number and keeps the enrolment it matches.
find_enrolment() {
  local serial matches
  serial=$(tr -d '[:space:]')
  [ -n "$serial" ] || fail 'give the serial number on standard input'
  matches=$(enrolments | serial=$serial jq -rs '.[].enrolment | select(.state == "active" and .serialNumber == env.serial) | .enrolmentId') || exit 1
  [ "$(grep -c . <<<"$matches")" = 1 ] || fail 'the serial number does not match exactly one active enrolment'
  printf '%s\n' "$matches" >"$state/enrolment"
  show
}

show() {
  local id
  id=$(enrolment) || exit 1
  call GET "/api/v1/mdm/enrolments/$id" | jq '{state: .enrolment.state, osVersion: .enrolment.osVersion,
    issuer: .identity.issuer.kind, issuerName: .identity.issuer.name, identity: .identity.state, expiresAt: .identity.expiresAt}'
}

inventory() {
  local id command result=unknown
  id=$(enrolment) || exit 1
  command=$(jq -nc --arg id "$id" '{enrolmentId: $id, requestType: "DeviceInformation"}' |
    call POST /api/v1/mdm/inventory-queries | jq -er .commandUuid) || fail 'the query was not accepted'
  for _ in $(seq 60); do
    result=$(call GET "/api/v1/mdm/enrolments/$id/commands" |
      jq -r --arg command "$command" '.commands[] | select(.commandUuid == $command) | .state') || exit 1
    case $result in
      acknowledged)
        echo 'DeviceInformation: acknowledged'
        return
        ;;
      failed | expired | parked) fail "DeviceInformation: $result" ;;
    esac
    sleep 5
  done
  fail "DeviceInformation: $result after 5 minutes"
}

retire() {
  local id
  id=$(enrolment) || exit 1
  jq -nc --arg id "$id" '{enrolmentId: $id}' | keyed_call POST /api/v1/mdm/enrolment-retirements |
    jq '.receipt | {publicState, identityDisposition, identityCount}'
}

revocations() {
  call GET "$issuer/external/revocations-due" | jq '[.items[] | {issuer: .issuer.displayName, reason, expiresAt}]'
}

restore() {
  if issuer_is_built_in; then
    echo 'nothing to restore: the built-in CA is the issuer'
    return
  fi
  call DELETE "$issuer/external/activation" | jq '{state, displayName}'
  issuer_is_built_in || fail 'the built-in CA is not the issuer'
  echo 'the built-in CA is the issuer again'
}

# ca_requests counts what the CA was asked, without printing who asked.
ca_requests() {
  remote <<<'docker logs "$ca_name" 2>&1 | { grep -o "operation=[A-Za-z]*" || true; } | sort | uniq -c'
}

ca_pause() { remote <<<'docker pause "$ca_name" >/dev/null; echo "the lab CA is paused"'; }
ca_resume() { remote <<<'docker unpause "$ca_name" >/dev/null; echo "the lab CA answers again"'; }

ca_down() {
  issuer_is_built_in || fail 'the lab CA is still the issuer: run "restore" first'
  remote <<<'found=$(docker ps --all --quiet --filter "name=^/$ca_name\$"); if [ -n "$found" ]; then docker rm --force --volumes "$ca_name" >/dev/null; fi; echo "the lab CA is gone"'
}

forget_profile() {
  rm -f -- "$state/enrol.mobileconfig"
  echo 'the profile is gone'
}

case ${1:-} in
  status | preflight | configure | activate | mint | show | inventory | retire | revocations | restore) "$1" ;;
  ca-up | ca-private | ca-requests | ca-pause | ca-resume | ca-down | forget-profile) "${1//-/_}" ;;
  find) find_enrolment ;;
  *) fail 'usage: external-ca-proof.sh COMMAND, with the commands in external-ca-proof.md' ;;
esac
