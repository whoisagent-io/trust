# WhoIsAgent trust records

This repository holds WhoIsAgent's published signing keys, and will hold a daily list of fingerprints of the records WhoIsAgent signs, so that anyone can check a WhoIsAgent receipt offline, long after it was issued.

Service: https://whoisagent.io

## Signing keys

`whoisagent-keys.json` is a copy of the key set that WhoIsAgent serves at https://whoisagent.io/.well-known/whoisagent-keys.json. Every record WhoIsAgent signs carries two signatures, one with each algorithm below, and a checker accepts it only when both are valid under keys that were valid when the record was issued.

| kid | Algorithm | Fingerprint |
| --- | --- | --- |
| `whoisagent-ed25519-v1` | Ed25519 | `sha256:9e7d5ace3fc9803503098be9613f0f69be4452749ca84793b5a7c563ec069fc6` |
| `whoisagent-ml-dsa-65-v1` | ML-DSA-65 | `sha256:47abfc7edc3ac9479243e7866f6450816cf6b9fec530cfc1e8e783a22b756fb0` |

The fingerprint is `sha256:` and the SHA-256 hash, in hex, of the raw public key (the decoded `x` for Ed25519, the decoded `pub` for ML-DSA-65).

The key set is append-only: a key is never removed and its public key never changes. A key that is replaced stays listed with its dates, so records signed with it can still be checked. If the key set served by WhoIsAgent and this copy ever disagree, trust neither until the difference is explained.

## Checking a record offline

1. Take the key set from this repository, not from the service you are checking.
2. Check that each key's fingerprint is the one listed above.
3. Check the record's two signatures against the keys its header names, and that each key was valid at the record's issue time.

WhoIsAgent does not issue receipts yet. When it does, the full steps, with a reference checker and test vectors, will be in the guide for AI agents: https://whoisagent.io/docs/agents.md
