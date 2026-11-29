import os
router = {
    "device_type": "cisco_xe",
    "host": "192.168.56.104",
    "username": os.environ["ROUTER_USERNAME"],
    "password": os.environ["ROUTER_PASSWORD"],
    "port": 22,
    "timeout": 20
}

import json
import os
from datetime import datetime, timezone
from netmiko import ConnectHandler

LOG_FILE = "output/network_actions.jsonl"



if not os.path.exists(LOG_FILE):
    raise SystemExit("Network action log not found.")

with open(LOG_FILE) as file:
    actions = [json.loads(line) for line in file if line.strip()]

now = datetime.now(timezone.utc)

expired = [
    action for action in actions
    if action.get("status") == "applied"
    and action.get("expires_at")
    and datetime.fromisoformat(
        action["expires_at"]
    ) <= now
]

if not expired:
    print("No expired network restrictions.")
    raise SystemExit(0)

connection = ConnectHandler(**router)

commands = [
    "interface GigabitEthernet1",
    "no ip access-group BLOCK-SUSPICIOUS in",
    "exit",
    "no ip access-list extended BLOCK-SUSPICIOUS"
]

connection.send_config_set(commands)

check = connection.send_command("show access-lists")

if "BLOCK-SUSPICIOUS" in check:
    connection.disconnect()
    raise SystemExit("ACL removal could not be verified.")

connection.disconnect()

for action in expired:
    action["status"] = "expired_and_removed"
    action["removed_at"] = now.isoformat()

with open(LOG_FILE, "w") as file:
    for action in actions:
        file.write(json.dumps(action) + "\n")

print("Expired ACL removed successfully.")
print("Removal recorded in network_actions.jsonl.")
