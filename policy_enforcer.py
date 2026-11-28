import json
import ipaddress
import getpass
import requests
import urllib3
from pathlib import Path

urllib3.disable_warnings()

ROUTER = "192.168.56.102"
USERNAME = input("Router username: ")
PASSWORD = getpass.getpass("Router password: ")

ACL_NAME = "BLOCK-SUSPICIOUS"
INPUT_FILE = Path("output/siem_ready_events.jsonl")

BASE_URL = (
    f"https://{ROUTER}/restconf/data/"
    "Cisco-IOS-XE-native:native/ip/access-list/"
    f"Cisco-IOS-XE-acl:extended={ACL_NAME}"
)

HEADERS = {
    "Accept": "application/yang-data+json",
    "Content-Type": "application/yang-data+json"
}

# Read suspicious incidents
incidents = []

with INPUT_FILE.open() as file:
    for line in file:
        if line.strip():
            incidents.append(json.loads(line))

# Extract and validate unique IPv4 addresses
source_ips = set()

for incident in incidents:
    try:
        address = ipaddress.ip_address(incident["source_ip"])

        if address.version == 4 and address.is_global is False:
            if not (
                address.is_loopback
                or address.is_multicast
                or address.is_unspecified
                or address.is_reserved
            ):
                source_ips.add(str(address))

    except (KeyError, ValueError):
        continue

if not source_ips:
    raise SystemExit("No valid suspicious IPv4 addresses found.")

# Build dedicated ACL rules
rules = []

for index, address in enumerate(sorted(source_ips), start=1):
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

# Permit other traffic
rules.append({
    "sequence": str((len(rules) + 1) * 10),
    "ace-rule": {
        "action": "permit",
        "protocol": "ip",
        "any": [None],
        "dst-any": [None]
    }
})

payload = {
    "Cisco-IOS-XE-acl:extended": {
        "name": ACL_NAME,
        "access-list-seq-rule": rules
    }
}

# Create the dedicated ACL
response = requests.put(
    BASE_URL,
    auth=(USERNAME, PASSWORD),
    headers=HEADERS,
    json=payload,
    verify=False,
    timeout=30
)

print("ACL creation HTTP status:", response.status_code)

if not response.ok:
    print(response.text)
    raise SystemExit("ACL creation failed.")

# Read back the ACL to verify it exists
check = requests.get(
    BASE_URL,
    auth=(USERNAME, PASSWORD),
    headers=HEADERS,
    verify=False,
    timeout=30
)

print("ACL verification HTTP status:", check.status_code)

if check.ok:
    print(json.dumps(check.json(), indent=2))
    print("ACL created and verified.")
else:
    print(check.text)
    raise SystemExit("Could not verify the ACL.")
from netmiko import ConnectHandler
from datetime import datetime, timezone, timedelta

# Cisco router SSH connection
router = {
    "device_type": "cisco_xe",
    "host": "192.168.56.102",
    "username": USERNAME,
    "password": PASSWORD,
    "port": 22,
    "timeout": 20
}

# Attach ACL to the router interface using Python
connection = ConnectHandler(**router)

commands = [
    "interface GigabitEthernet1",
    "ip access-group BLOCK-SUSPICIOUS in"
]

connection.send_config_set(commands)

# Verify interface attachment
verification = connection.send_command(
    "show ip interface GigabitEthernet1"
)

if "Inbound  access list is BLOCK-SUSPICIOUS" not in verification:
    connection.disconnect()
    raise SystemExit("ACL interface attachment could not be verified.")

print("ACL successfully attached and verified.")

connection.disconnect()

# Record the action and expiry time
expiry = datetime.now(timezone.utc) + timedelta(minutes=10)

action = {
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "source_ips": sorted(source_ips),
    "action": "block",
    "status": "applied",
    "acl": ACL_NAME,
    "interface": "GigabitEthernet1",
    "direction": "in",
    "expires_at": expiry.isoformat()
}

with open("output/network_actions.jsonl", "a") as file:
    file.write(json.dumps(action) + "\n")

print("Network action recorded.")
print("ACL expiry:", expiry.isoformat())
