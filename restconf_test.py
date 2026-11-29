
import os
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ROUTER_IP = "192.168.56.104"
USERNAME = os.getenv("ROUTER_USERNAME")
PASSWORD = os.getenv("ROUTER_PASSWORD")

if not USERNAME or not PASSWORD:
    raise RuntimeError("Router credentials are not configured.")

url = f"https://{ROUTER_IP}/restconf/data/ietf-interfaces:interfaces"

headers = {
    "Accept": "application/yang-data+json"
}

try:
    response = requests.get(
        url,
        headers=headers,
        auth=(USERNAME, PASSWORD),
        verify=False,
        timeout=10
    )

    print("HTTP status:", response.status_code)
    print("Response:", response.text[:2000])

    if response.status_code == 200:
        print("SUCCESS: RESTCONF connection is working.")
    else:
        print("RESTCONF request was unsuccessful.")

except requests.exceptions.RequestException as error:
    print("Connection error:", error)
