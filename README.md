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

The folder [`checker/`](checker/) holds the reference checker: a small Go program with no dependency outside the standard library, its test vectors, and a [README](checker/README.md) with every step. Build it from source:

```sh
cd checker && go build -o whoisagent-check ./cmd/whoisagent-check
./whoisagent-check receipt receipt.jws --keys ../whoisagent-keys.json
```

The fingerprints above are built into it, and it refuses a key set that holds any other key. To write a checker of your own, or to check by hand:

1. Take the key set from this repository, not from the party that shows you the record.
2. Check that each key's fingerprint is the one listed above.
3. Check the record's two signatures against the keys its header names, and that each key was valid at the record's issue time.
4. Run your checker on the test vectors in [`checker/vectors/`](checker/vectors/). Their keys are for tests only.

WhoIsAgent does not issue receipts yet. The guide for AI agents, https://whoisagent.io/docs/agents.md, says how to ask for one when it does.

## Licence

The folder `checker/` is under the Apache License 2.0 (`checker/LICENSE`), Copyright 2026 WhoIsAgent.
