# Objective 3 — Router IP Configuration Update

## Purpose
Update the Cisco CSR1000V router IP address references in the Python network enforcement and cleanup scripts following the replacement of the virtual router.

## Configuration Update
The router IP address was updated from `192.168.56.102` to `192.168.56.104`.

Files updated:
- `policy_enforcer.py` — two references updated.
- `ttl_cleanup.py` — one reference updated.

## Verification
The Linux grep command was used to verify the updated IP address references in both scripts.

The verification confirmed that all three identified references now use `192.168.56.104`.

## Result
The router IP configuration update was completed and verified successfully.

This update ensures that the network enforcement and cleanup scripts reference the replacement Cisco CSR1000V router.

## Evidence
The terminal output showing the address replacement and verification is retained as practical evidence.
