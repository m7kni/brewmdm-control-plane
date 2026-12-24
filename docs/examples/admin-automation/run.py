#!/usr/bin/env python3
"""One administrative automation run over the BrewMDM API with a bearer credential.

It creates a webhook sink, two subscriptions, a device group, a profile delivery,
a package assignment and a device note, waits for signed webhooks, then removes
or withdraws all of it. Use a non-production deployment and a test Mac.
See the operator guide, "Scripted bearer automation run".
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import pathlib
import plistlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

# Uploads are refused under the identifier namespaces the server keeps for itself.
PROFILE_IDENTIFIER = "com.example.automation-check"
USER_AGENT = "brewmdm-automation-check/1"


class Failed(Exception):
    """A step did not give the expected result."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: it would send the credential somewhere else."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def https_origin(value: str) -> str:
    parts = urllib.parse.urlsplit(value)
    if parts.scheme != "https" or not parts.netloc or parts.username or parts.query:
        raise argparse.ArgumentTypeError("expected an https URL without credentials or a query")
    return value.rstrip("/")


def read_secret(path: str) -> str:
    value = pathlib.Path(path).read_text(encoding="utf-8").strip()
    if not value or any(c.isspace() for c in value):
        raise Failed(f"{path} must hold one secret and nothing else")
    return value


def read_headers(path: str | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    if path:
        for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                name, separator, value = line.partition(":")
                if not separator:
                    raise Failed(f"{path}: each line must be 'Name: value'")
                headers[name.strip()] = value.strip()
    return headers


def send(method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with OPENER.open(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
    except urllib.error.URLError as error:
        raise Failed(f"{method} {urllib.parse.urlsplit(url).path}: {error.reason}") from None


class API:
    def __init__(self, origin: str, token: str, extra_headers: dict[str, str]) -> None:
        self.origin = origin
        self.headers = {
            **extra_headers,
            "Authorization": f"Bearer {token}",
            "User-Agent": USER_AGENT,
        }

    def call(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        key: bool = False,
        if_match: int | None = None,
    ) -> Any:
        headers = dict(self.headers)
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if key:
            headers["Idempotency-Key"] = str(uuid.uuid4())
        if if_match is not None:
            headers["If-Match"] = f'"{if_match}"'
        status, content = send(method, self.origin + path, headers, body)
        print(f"  {method} {path.partition('?')[0]} -> {status}")
        if not 200 <= status <= 299:
            raise Failed(f"{method} {path}: HTTP {status} {content[:400].decode(errors='replace')}")
        return json.loads(content) if content else None


def poll(what: str, minutes: float, probe: Callable[[], Any]) -> Any:
    """Call probe every five seconds until it returns something."""
    print(f"  waiting up to {minutes:g} min for {what}")
    deadline = time.monotonic() + minutes * 60
    while True:
        result = probe()
        if result:
            return result
        if time.monotonic() > deadline:
            raise Failed(f"timed out waiting for {what}")
        time.sleep(5)


class Receiver:
    """Reads what the webhook receiver accepted, signing with the sink's key."""

    def __init__(self, url: str, signing_key: str) -> None:
        self.url = url
        self.key = signing_key.encode()

    def call(self, method: str) -> Any:
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        message = f"{stamp}\n{method} /events".encode()
        headers = {
            "User-Agent": USER_AGENT,
            "X-BrewMDM-Timestamp": stamp,
            "X-BrewMDM-Signature": hmac.new(self.key, message, hashlib.sha256).hexdigest(),
        }
        status, content = send(method, self.url + "/events", headers, None)
        if status not in (200, 204):
            raise Failed(f"webhook receiver: {method} /events gave HTTP {status}")
        return json.loads(content) if content else None

    def wait(
        self, what: str, minutes: float, match: Callable[[dict[str, Any]], bool]
    ) -> dict[str, Any]:
        event = poll(
            f"a signed webhook for {what}",
            minutes,
            lambda: next((e for e in self.call("GET")["events"] if match(e)), None),
        )
        print(f"  received {event['eventType']}, record {event['eventRecordId']}")
        return event


def refers_to(event: dict[str, Any], part: str, identifier: str) -> bool:
    ref = event.get(part) or {}
    return str(ref.get("id", "")).lower() == identifier.lower()


def command_done(enrolment_id: str, commands: set[str]) -> Callable[[dict[str, Any]], bool]:
    """Match the outcome of one of these commands, never of any other."""

    def match(event: dict[str, Any]) -> bool:
        if not refers_to(event, "related", enrolment_id):
            return False
        if not any(refers_to(event, "subject", command) for command in commands):
            return False
        if event["eventType"] == "mdm.command.failed":
            raise Failed(f"the device refused command {event['subject']['id']}")
        return event["eventType"] == "mdm.command.completed"

    return match


def profile_deliveries(api: API, enrolment_id: str) -> list[dict[str, Any]]:
    """The enrolment's records for the example profile, sent or still being worked out."""
    read = api.call("GET", f"/api/v1/mdm/profiles/enrolments/{enrolment_id}")
    return [d for d in read["deliveries"] if d.get("profileIdentifier") == PROFILE_IDENTIFIER]


def new_commands(api: API, enrolment_id: str, upload: dict[str, Any], before: set[str]) -> set[str]:
    """The commands that deliver this upload, once the server has made them."""
    records = profile_deliveries(api, enrolment_id)
    for record in records:
        if (
            record.get("layerAssignmentId") == upload.get("layerAssignmentId")
            and record.get("layerRevision") == upload.get("layerRevision")
            and record.get("state") in ("rejected", "evaluation_withheld")
        ):
            raise Failed(f"the server did not select the uploaded profile: {record['state']}")
    return {d["commandUuid"] for d in records if d.get("commandUuid")} - before


def installed(api: API, enrolment_id: str, profile_id: str) -> bool:
    records = profile_deliveries(api, enrolment_id)
    if any(d.get("transitionState") == "failed" for d in records):
        raise Failed("the profile installation reads as failed")
    return any(
        d.get("transitionState") == "effective" and d.get("effectiveProfileId") == profile_id
        for d in records
    )


def removed(api: API, enrolment_id: str) -> bool:
    records = profile_deliveries(api, enrolment_id)
    states = {d.get("transitionState") for d in records if d.get("commandUuid")}
    if "failed" in states:
        raise Failed("the profile removal reads as failed")
    return states == {"absent"}


def profile_bytes() -> bytes:
    payload = {
        "PayloadType": "com.apple.ManagedClient.preferences",
        "PayloadIdentifier": PROFILE_IDENTIFIER + ".preferences",
        "PayloadUUID": "6F0E0C7A-2C7E-4D55-9A3D-0D7E5B1C9A11",
        "PayloadVersion": 1,
        "PayloadContent": {
            PROFILE_IDENTIFIER: {"Forced": [{"mcx_preference_settings": {"Present": True}}]},
        },
    }
    return plistlib.dumps(
        {
            "PayloadType": "Configuration",
            "PayloadIdentifier": PROFILE_IDENTIFIER,
            "PayloadUUID": "2B9C64D1-8E1F-4C0B-A2B6-51C4B8F7D2E0",
            "PayloadVersion": 1,
            "PayloadDisplayName": "Automation check",
            "PayloadScope": "System",
            "PayloadContent": [payload],
        }
    )


def list_devices(api: API) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    cursor = None
    while True:
        query = "" if cursor is None else "?" + urllib.parse.urlencode({"cursor": cursor})
        page = api.call("GET", "/api/v1/devices" + query)
        devices += page["items"]
        cursor = page.get("nextCursor")
        if not cursor:
            return devices


def run(args: argparse.Namespace, undo: list[tuple[str, Callable[[], Any]]]) -> None:
    signing_key = read_secret(args.signing_key_file)
    api = API(args.url, read_secret(args.token_file), read_headers(args.header_file))
    receiver = Receiver(args.receiver_url, signing_key)
    enrolment = args.enrolment_id
    assignments = f"/api/v1/mdm/package-catalogue/items/{args.package_item_id}/assignments"

    print("check the starting state")
    receiver.call("DELETE")
    # Added first, so it runs last, after every webhook has been read.
    undo.append(("events held by the webhook receiver", lambda: receiver.call("DELETE")))
    for existing in api.call("GET", assignments)["items"]:
        if existing["targetId"] == enrolment and not existing.get("withdrawnAt"):
            raise Failed(
                "the package item is already assigned to this enrolment; choose another item"
            )
    # The serial number ties the agent's new device record to this MDM enrolment.
    target = api.call("GET", f"/api/v1/mdm/enrolments/{enrolment}")["enrolment"]
    serial = target["serialNumber"]
    if not serial:
        raise Failed("the MDM enrolment reports no serial number; enrol the Mac by device")

    print("register the webhook sink and subscriptions")
    sink = api.call(
        "POST",
        "/api/v1/notifications/sinks",
        {
            "kind": "webhook",
            "destinationSource": "sealed",
            "host": "",
            "url": args.receiver_url + "/",
            "signingKey": signing_key,
            "recipient": "",
        },
    )["id"]
    undo.append(
        ("webhook sink " + sink, lambda: api.call("DELETE", f"/api/v1/notifications/sinks/{sink}"))
    )
    for event_type in ("endpoint.enrolled", "mdm.command.completed", "mdm.command.failed"):
        created = api.call(
            "POST", "/api/v1/notifications/subscriptions", {"sinkId": sink, "eventType": event_type}
        )["id"]
        path = f"/api/v1/notifications/subscriptions/{created}"
        undo.append(("subscription " + created, lambda path=path: api.call("DELETE", path)))
    api.call("POST", f"/api/v1/notifications/sinks/{sink}/test", {})
    receiver.wait("the test delivery", 2, lambda e: e["eventType"] == "notification.test")

    print("ENROL THE BREWMDM AGENT ON THE LAB MAC NOW, and approve it if your deployment asks")

    def this_mac(event: dict[str, Any]) -> bool:
        if event["eventType"] != "endpoint.enrolled" or not event.get("subject"):
            return False
        # The serial number arrives with the agent's first inventory.
        return any(
            item["id"] == event["subject"]["id"]
            and (item.get("facts") or {}).get("serialNumber") == serial
            for item in list_devices(api)
        )

    enrolled = receiver.wait("the test Mac's endpoint.enrolled", args.enrolment_minutes, this_mac)
    device = enrolled["subject"]["id"]

    print("list devices")
    devices = list_devices(api)
    if not any(item["id"] == device for item in devices):
        raise Failed(f"the enrolled device {device} is not in the device list")
    print(f"  {len(devices)} devices listed, including {device}")

    print("create a group and change its membership")
    name = "Automation check " + uuid.uuid4().hex[:8]
    created = api.call("POST", "/api/v1/device-groups", {"name": name, "endpointIds": []}, key=True)
    group = created["result"]["group"]["id"]
    revision = [created["result"]["revision"]["revision"]]
    undo.append(
        (
            "group " + group,
            lambda: api.call("DELETE", f"/api/v1/device-groups/{group}", if_match=revision[0]),
        )
    )
    for members in ([device], []):
        revised = api.call(
            "POST",
            f"/api/v1/device-groups/{group}/revisions",
            {
                "name": name,
                "endpointIds": members,
                "enrolmentIds": [],
                "expectedRevision": revision[0],
            },
            key=True,
        )
        revision[0] = revised["result"]["revision"]["revision"]
        read = api.call("GET", f"/api/v1/device-groups/{group}")
        if read["result"]["revision"]["endpointIds"] != members:
            raise Failed("the group does not hold the members just written")

    print("assign a profile, and receive the command completion")
    removal_body = {"enrolmentId": enrolment, "payloadIdentifier": PROFILE_IDENTIFIER}

    def remove_profile() -> Any:
        return api.call("POST", "/api/v1/mdm/profiles/removals", removal_body, key=True)

    before = {d["commandUuid"] for d in profile_deliveries(api, enrolment) if d.get("commandUuid")}
    upload = api.call(
        "POST",
        "/api/v1/mdm/profiles",
        {"enrolmentId": enrolment, "profile": base64.b64encode(profile_bytes()).decode()},
        key=True,
    )
    undo.append(("profile " + PROFILE_IDENTIFIER, remove_profile))
    # An accepted upload usually names no command yet: the server makes it later.
    commands = {upload["commandUuid"]} if upload.get("commandUuid") else set()
    commands = commands or poll(
        "the command that delivers the profile",
        args.command_minutes,
        lambda: new_commands(api, enrolment, upload, before),
    )
    receiver.wait(
        "the profile installation command",
        args.command_minutes,
        command_done(enrolment, commands),
    )
    poll(
        "the profile to read as installed",
        args.command_minutes,
        lambda: installed(api, enrolment, upload["profileId"]),
    )

    print("unassign the profile")
    removal = remove_profile()["removal"]
    undo.pop()
    # The API does not name the command of a later removal, so read the profile's
    # own state. A removal that does name one must also report it complete.
    if removal.get("commandUuid"):
        receiver.wait(
            "the profile removal command",
            args.command_minutes,
            command_done(enrolment, {removal["commandUuid"]}),
        )
    poll(
        "the profile to read as removed",
        args.command_minutes,
        lambda: removed(api, enrolment),
    )

    print("assign and unassign a package")
    assignment = api.call(
        "POST",
        assignments,
        {
            "targetKind": "enrolment",
            "targetId": enrolment,
            "versionPolicy": "follow-approved",
            # Updates an installed app only, so a Mac without the app gets nothing.
            "mode": "update-only",
        },
    )["id"]

    def withdraw() -> Any:
        return api.call("POST", f"{assignments}/{assignment}/withdrawal", {})

    undo.append(("package assignment " + assignment, withdraw))
    withdraw()
    undo.pop()

    print("add a device note")
    note = api.call(
        "POST",
        f"/api/v1/devices/{device}/notes",
        {"body": "Scripted bearer automation run"},
        key=True,
    )["subjectId"]
    undo.append(
        (
            "note " + note,
            lambda: api.call("POST", f"/api/v1/devices/{device}/notes/{note}/redact", key=True),
        )
    )


def clean_up(undo: list[tuple[str, Callable[[], Any]]]) -> list[str]:
    """Undo in reverse order, trying every step even when one fails."""
    left = []
    print("remove what the run made")
    while undo:
        label, action = undo.pop()
        try:
            action()
        except Exception as error:  # noqa: BLE001 - one failed removal must not stop the others
            left.append(f"{label}: {error}")
    return left


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True, type=https_origin, help="console origin")
    parser.add_argument("--token-file", required=True, help="file holding the agent credential")
    parser.add_argument(
        "--header-file", help="extra 'Name: value' request headers, for an access proxy"
    )
    parser.add_argument(
        "--receiver-url", required=True, type=https_origin, help="webhook receiver origin"
    )
    parser.add_argument(
        "--signing-key-file", required=True, help="file holding the webhook signing key"
    )
    parser.add_argument(
        "--enrolment-id", required=True, help="active MDM enrolment UUID of the test Mac"
    )
    parser.add_argument(
        "--package-item-id", required=True, help="package catalogue item with an approved revision"
    )
    parser.add_argument("--enrolment-minutes", type=float, default=30)
    parser.add_argument("--command-minutes", type=float, default=15)
    args = parser.parse_args()

    undo: list[tuple[str, Callable[[], Any]]] = []
    failure = None
    try:
        run(args, undo)
    except (Failed, OSError, KeyError, ValueError, KeyboardInterrupt) as error:
        failure = f"{type(error).__name__}: {error}"
    finally:
        left = clean_up(undo)

    for item in left:
        print(f"NOT REMOVED {item}", file=sys.stderr)
    if failure:
        print(f"FAILED {failure}", file=sys.stderr)
    if failure or left:
        return 1
    print("PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
