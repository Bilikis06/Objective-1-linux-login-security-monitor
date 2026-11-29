
import os
import json
import ipaddress
import getpass
import urllib3
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from netmiko import ConnectHandler

ROUTER = "192.168.56.104"
POLICY_FILE = Path("data/network_policy.json")
ACTION_FILE = Path("output/network_actions.jsonl")

# Self-signed certificate for this isolated coursework router only.
# Use a trusted CA certificate in production.
VERIFY_TLS = False
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def get_credentials():
    username = os.environ.get("ROUTER_USERNAME")
    password = os.environ.get("ROUTER_PASSWORD")

    if not username:
        username = input("Router username: ")
    if not password:
        password = getpass.getpass("Router password: ")

    if not username or not password:
        raise SystemExit("Router credentials are required.")

    return username, password


def read_actions():
    actions = []

    if not ACTION_FILE.exists():
        raise SystemExit("Network action log not found.")

    with ACTION_FILE.open() as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                actions.append(json.loads(line))
            except json.JSONDecodeError:
                print("Skipping invalid JSON line:", line_number)

    return actions


def get_action_ips(action):
    values = []

    if action.get("source_ip"):
        values.append(action["source_ip"])

    if isinstance(action.get("source_ips"), list):
        values.extend(action["source_ips"])

    valid = set()
    for value in values:
        try:
            address = ipaddress.ip_address(value)
            if address.version == 4:
                valid.add(str(address))
        except (ValueError, TypeError):
            continue

    return valid


def get_expiry(action):
    value = action.get("expires_at")
    if not value:
        return None

    try:
        expiry = datetime.fromisoformat(value)
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return expiry.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def make_restconf_session():
    session = requests.Session()
    retry = Retry(
        total=3,
        connect=3,
        read=3,
        backoff_factor=1,
        status_forcelist=[429, 500, 502, 503, 504],
        method_whitelist=frozenset(["GET", "PUT", "DELETE"])
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    return session


def build_acl_payload(acl_name, addresses):
    rules = []

    for index, address in enumerate(sorted(addresses), start=1):
        rules.append({
            "sequence": str(index * 10),
            "ace-rule": {
                "action": "deny",
                "protocol": "ip",
                "ipv4-address": address,
                "mask": "0.0.0.0",
                "dst-any": [None]
            }
        })

    rules.append({
        "sequence": str((len(rules) + 1) * 10),
        "ace-rule": {
            "action": "permit",
            "protocol": "ip",
            "any": [None],
            "dst-any": [None]
        }
    })

    return {
        "Cisco-IOS-XE-acl:extended": {
            "name": acl_name,
            "access-list-seq-rule": rules
        }
    }


def save_actions(actions):
    temporary_file = ACTION_FILE.with_suffix(".tmp")

    with temporary_file.open("w") as file:
        for action in actions:
            file.write(json.dumps(action) + "\n")

    temporary_file.replace(ACTION_FILE)


def main():
    if not POLICY_FILE.exists():
        raise SystemExit("Network policy file not found.")

    with POLICY_FILE.open() as file:
        policy = json.load(file)

    acl_name = policy.get("acl_name", "BLOCK-SUSPICIOUS")
    interface = policy.get("interface", "GigabitEthernet1")
    direction = policy.get("direction", "in")

    if direction not in ("in", "out"):
        raise SystemExit("Policy direction must be 'in' or 'out'.")

    actions = read_actions()
    now = datetime.now(timezone.utc)

    # Find restrictions that have passed their expiry time.
    expired_records = []
    active_ips = set()

    for action in actions:
        if action.get("status") != "applied":
            continue

        expiry = get_expiry(action)

        # Old records without an expiry are not automatically treated
        # as active restrictions.
        if expiry is None:
            continue

        if expiry <= now:
            expired_records.append(action)
        else:
            active_ips.update(get_action_ips(action))

    if not expired_records:
        print("No expired network restrictions to remove.")
        return

    username, password = get_credentials()

    session = make_restconf_session()
    encoded_acl = quote(acl_name, safe="")
    base_url = (
        f"https://{ROUTER}/restconf/data/"
        "Cisco-IOS-XE-native:native/ip/access-list/"
        f"Cisco-IOS-XE-acl:extended={encoded_acl}"
    )

    headers = {
        "Accept": "application/yang-data+json",
        "Content-Type": "application/yang-data+json"
    }
    auth = (username, password)

    try:
        # Read the ACL before changing or deleting it.
        existing = session.get(
            base_url,
            auth=auth,
            headers=headers,
            verify=VERIFY_TLS,
            timeout=20
        )

        if existing.status_code not in (200, 404):
            raise RuntimeError(
                "Could not read ACL: "
                + str(existing.status_code) + " " + existing.text
            )

        router = {
            "device_type": "cisco_xe",
            "host": ROUTER,
            "username": username,
            "password": password,
            "port": 22,
            "timeout": 20
        }

        connection = ConnectHandler(**router)

        try:
            if active_ips:
                # Keep the ACL attached, but rebuild it with only
                # restrictions whose expiry times have not passed.
                payload = build_acl_payload(acl_name, active_ips)

                response = session.put(
                    base_url,
                    auth=auth,
                    headers=headers,
                    json=payload,
                    verify=VERIFY_TLS,
                    timeout=20
                )

                if response.status_code not in (200, 201, 204):
                    raise RuntimeError(
                        "Could not update ACL: "
                        + str(response.status_code) + " " + response.text
                    )

                check = session.get(
                    base_url,
                    auth=auth,
                    headers=headers,
                    verify=VERIFY_TLS,
                    timeout=20
                )

                if check.status_code != 200:
                    raise RuntimeError("Updated ACL could not be verified.")

                print("Expired restrictions removed from the ACL.")
                print("Restrictions still active:", sorted(active_ips))

            else:
                # No unexpired restrictions remain: detach the ACL.
                command = (
                    "no ip access-group " + acl_name + " " + direction
                )
                connection.send_config_set([
                    "interface " + interface,
                    command
                ])

                verification = connection.send_command(
                    "show ip interface " + interface
                )

                if acl_name in verification:
                    raise RuntimeError(
                        "ACL is still shown on the interface:\n"
                        + verification
                    )

                # Delete the dedicated ACL after detaching it.
                if existing.status_code == 200:
                    response = session.delete(
                        base_url,
                        auth=auth,
                        headers=headers,
                        verify=VERIFY_TLS,
                        timeout=20
                    )

                    if response.status_code not in (200, 204, 404):
                        raise RuntimeError(
                            "Could not delete ACL: "
                            + str(response.status_code) + " " + response.text
                        )

                print("No active restrictions remain.")
                print("ACL detached and removed.")

        finally:
            connection.disconnect()

        # Update the audit history only after router changes are verified.
        for action in expired_records:
            action_ips = get_action_ips(action)

            # Do not mark a record removed if one of its IPs is still
            # covered by another unexpired action.
            if action_ips.isdisjoint(active_ips):
                action["status"] = "expired_and_removed"
                action["removed_at"] = now.isoformat()
            else:
                action["status"] = "partially_expired"
                action["removed_at"] = now.isoformat()

        save_actions(actions)
        print("Network action history updated.")

    except Exception as error:
        raise SystemExit("TTL cleanup failed: " + str(error))

    finally:
        session.close()


if __name__ == "__main__":
    main()
