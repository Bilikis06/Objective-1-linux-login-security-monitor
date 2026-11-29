
import os
import json
import ipaddress
import getpass
import warnings
from pathlib import Path
from datetime import datetime, timezone, timedelta
from urllib.parse import quote

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from netmiko import ConnectHandler

# Coursework lab settings
ROUTER = "192.168.56.104"
POLICY_FILE = Path("data/network_policy.json")
INPUT_FILE = Path("output/siem_ready_events.jsonl")
ACTION_FILE = Path("output/network_actions.jsonl")

# The CSR1000V lab uses a self-signed certificate.
# Use a trusted CA certificate instead of verify=False in production.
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


def load_json(path):
    with path.open() as file:
        return json.load(file)


def read_jsonl(path):
    records = []
    if not path.exists():
        return records

    with path.open() as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                print("Skipping invalid JSON line:", line_number)

    return records


def append_action(action):
    ACTION_FILE.parent.mkdir(parents=True, exist_ok=True)
    with ACTION_FILE.open("a") as file:
        file.write(json.dumps(action) + "\n")


def get_source_ip(incident):
    try:
        address = ipaddress.ip_address(incident["source_ip"])
        if address.version != 4:
            return None
        if (
            address.is_loopback
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        ):
            return None
        return str(address)
    except (KeyError, ValueError, TypeError):
        return None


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


def active_blocked_ips(actions, now):
    active = set()
    for action in actions:
        if action.get("status") != "applied":
            continue
        expiry = get_expiry(action)
        if expiry and expiry > now:
            active.update(get_action_ips(action))
    return active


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


def main():
    if not POLICY_FILE.exists():
        raise SystemExit("Network policy file not found.")
    if not INPUT_FILE.exists():
        raise SystemExit("SIEM-ready input file not found.")

    policy = load_json(POLICY_FILE)

    if not policy.get("blocking_enabled", False):
        print("Network blocking is disabled in the policy.")
        return

    minimum_attempts = int(policy.get("minimum_failed_attempts", 3))
    ttl_minutes = int(policy.get("ttl_minutes", 10))
    acl_name = policy.get("acl_name", "BLOCK-SUSPICIOUS")
    interface = policy.get("interface", "GigabitEthernet1")
    direction = policy.get("direction", "in")

    if minimum_attempts < 1 or ttl_minutes < 1:
        raise SystemExit("Minimum attempts and TTL must be positive numbers.")
    if direction not in ("in", "out"):
        raise SystemExit("Policy direction must be 'in' or 'out'.")

    allowed_ips = set()
    for value in policy.get("allowed_ips", []):
        try:
            allowed_ips.add(str(ipaddress.ip_address(value)))
        except ValueError:
            raise SystemExit("Invalid IP address in the allowlist: " + str(value))

    incidents = read_jsonl(INPUT_FILE)
    actions = read_jsonl(ACTION_FILE)
    now = datetime.now(timezone.utc)

    # Keep existing restrictions that have not expired.
    desired_ips = active_blocked_ips(actions, now)

    # Select valid suspicious sources from the correlated incidents.
    new_ips = set()

    for incident in incidents:
        try:
            attempts = int(incident.get("total_failed_attempts", 0))
        except (TypeError, ValueError):
            continue

        if attempts < minimum_attempts:
            continue

        address = get_source_ip(incident)
        if not address:
            continue

        if address in allowed_ips:
            print("Allowlisted address skipped:", address)
            continue

        new_ips.add(address)

    # Do not create a new action for an address already actively blocked.
    new_ips -= desired_ips

    if not new_ips and not desired_ips:
        print("No eligible suspicious IP addresses to block.")
        return

    desired_ips.update(new_ips)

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
        # Read before writing: check whether this dedicated ACL exists.
        existing = session.get(
            base_url,
            auth=auth,
            headers=headers,
            verify=VERIFY_TLS,
            timeout=20
        )

        if existing.status_code not in (200, 404):
            raise RuntimeError(
                "Could not read the existing ACL: "
                + str(existing.status_code) + " " + existing.text
            )

        payload = build_acl_payload(acl_name, desired_ips)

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
                "ACL update failed: "
                + str(response.status_code) + " " + response.text
            )

        # Read back the ACL to verify the configuration.
        check = session.get(
            base_url,
            auth=auth,
            headers=headers,
            verify=VERIFY_TLS,
            timeout=20
        )
        if check.status_code != 200:
            raise RuntimeError("ACL could not be verified after the update.")

        # Attach the dedicated ACL to the selected interface.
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
            commands = [
                "interface " + interface,
                "ip access-group " + acl_name + " " + direction
            ]
            connection.send_config_set(commands)

            verification = connection.send_command(
                "show ip interface " + interface
            )

            expected = (
                "Inbound access list is " + acl_name
                if direction == "in"
                else "Outgoing access list is " + acl_name
            )

            if acl_name not in verification:
                raise RuntimeError(
                    "ACL attachment could not be verified. Router output:\n"
                    + verification
                )
        finally:
            connection.disconnect()

        # Record new actions only after successful router verification.
        expiry = now + timedelta(minutes=ttl_minutes)

        for address in sorted(new_ips):
            append_action({
                "timestamp": now.isoformat(),
                "source_ip": address,
                "action": "block",
                "status": "applied",
                "acl": acl_name,
                "interface": interface,
                "direction": direction,
                "expires_at": expiry.isoformat()
            })

        print("ACL successfully updated and attached.")
        print("New IP addresses blocked:", sorted(new_ips))
        print("Total active blocked IP addresses:", len(desired_ips))
        print("Expiry time for new restrictions:", expiry.isoformat())

    except Exception as error:
        for address in sorted(new_ips):
            append_action({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_ip": address,
                "action": "block",
                "status": "failed",
                "reason": str(error)
            })
        raise SystemExit("Network enforcement failed: " + str(error))

    finally:
        session.close()


if __name__ == "__main__":
    main()
