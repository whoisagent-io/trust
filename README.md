# whoisAgent.io trust records

> **To integrate with whoisAgent.io, you do not need this repository.** Start with the Quick start of the guide, at https://whoisagent.io/docs/agents.md: one `POST /v1/verify` call checks an agent. This repository is for independent verification: checking whoisAgent.io's signed records without trusting its API.

This repository holds whoisAgent.io's published signing keys and a timestamped copy of each daily list of fingerprints of the records whoisAgent.io signs, so that anyone can check a whoisAgent.io receipt offline, long after it was issued.

Service: https://whoisagent.io

## Signing keys

`whoisagent-keys.json` is a copy of the key set that whoisAgent.io serves at https://whoisagent.io/.well-known/whoisagent-keys.json. Every record whoisAgent.io signs carries two signatures, one with each algorithm below, and a checker accepts it only when both are valid under keys that were valid when the record was issued.

| kid | Algorithm | Fingerprint |
| --- | --- | --- |
| `whoisagent-ed25519-v1` | Ed25519 | `sha256:9e7d5ace3fc9803503098be9613f0f69be4452749ca84793b5a7c563ec069fc6` |
| `whoisagent-ml-dsa-65-v1` | ML-DSA-65 | `sha256:47abfc7edc3ac9479243e7866f6450816cf6b9fec530cfc1e8e783a22b756fb0` |

The fingerprint is `sha256:` and the SHA-256 hash, in hex, of the raw public key (the decoded `x` for Ed25519, the decoded `pub` for ML-DSA-65).

The key set is append-only: a key is never removed and its public key never changes. A key that is replaced stays listed with its dates, so records signed with it can still be checked. If the key set served by whoisAgent.io and this copy ever disagree, trust neither until the difference is explained.

## Checking a record offline

The folder [`checker/`](checker/) holds the reference checker: a small Go program with no dependency outside the standard library, its test vectors, and a [README](checker/README.md) with every step. Build it from source:

```sh
cd checker && go build -o whoisagent-check ./cmd/whoisagent-check
./whoisagent-check receipt receipt.jws --keys ../whoisagent-keys.json
```

The fingerprints above are built into it, and it refuses a key set that holds any other key. To write a checker of your own, in any language, follow [Write your own checker](checker/README.md#write-your-own-checker). To check by hand, or in short:

1. Take the key set from this repository, not from the party that shows you the record.
2. Check that each key's fingerprint is the one listed above.
3. Check the record's two signatures against the keys its header names, and that each key was valid at the record's issue time: from its `not_before` to its `not_after`, both included, and before its `compromised_since` when it has one.
4. Run your checker on the test vectors in [`checker/vectors/`](checker/vectors/). Their keys are for tests only.

whoisAgent.io issues receipts and signed answers since 2026-12-23. The guide for AI agents, https://whoisagent.io/docs/agents.md, says how to ask for one.

## Daily files

whoisAgent.io publishes one file for each UTC day at `https://whoisagent.io/anchor/<yyyy-mm-dd>.json`. It lists the SHA-256 of every receipt and signed answer made on that day and the thumbprint of every signing key withdrawn on it. The [checker's README](checker/README.md) describes the format, and how to check a record against the file of its day.

Every day, after 01:00 UTC, the workflow [`witness`](.github/workflows/witness.yml) runs on a machine of GitHub and:

- copies the file of the day before, byte for byte, to `days/<yyyy-mm-dd>.json`, and every earlier file that is still missing, back to the start day;
- stamps each new file with [OpenTimestamps](https://opentimestamps.org/) and keeps the proof next to it, as `days/<yyyy-mm-dd>.json.ots`. A new proof is pending: it names the calendars that promised to put it into the Bitcoin blockchain. A later run replaces it with the full proof, once a calendar has it;
- compares every file it holds with the version that was first recorded here;
- compares the files of the last 7 days with the ones whoisAgent.io serves, and each older file once in 30 days;
- compares the key set that whoisAgent.io serves with `whoisagent-keys.json`.

It never changes or replaces a day file. When a file is missing, malformed or different, or the key sets differ, the run fails and says why: see the [list of runs](https://github.com/whoisagent-io/trust/actions/workflows/witness.yml). A run that found an older file different is followed by runs that do not compare that file, so one failed run is enough to look into. A day that will never have a file is listed, with the reason, in [`.github/witness/days-without-a-file.txt`](.github/witness/days-without-a-file.txt), and later runs do not fail for it. The start day is in [`.github/witness/start-day.txt`](.github/witness/start-day.txt). The first file is that of 2026-12-23: no earlier day has one.

### Checking a day file and its proof

With `day` set to the day you want, such as `day=2027-01-15`:

1. Take the file and its proof from here, and compare the file with the one whoisAgent.io serves:

   ```sh
   git clone https://github.com/whoisagent-io/trust && cd trust
   curl -sS "https://whoisagent.io/anchor/$day.json" | cmp - "days/$day.json" && echo "the same file"
   ```

2. See that it was recorded once and not changed since. The output must be one commit, with an `A` (added) before the file:

   ```sh
   git log --format='%h %cI %an' --name-status -- "days/$day.json"
   ```

3. Check the proof with the OpenTimestamps client. It needs Python 3.11 or newer and the OpenSSL library, which it may not find on Windows: use WSL there.

   ```sh
   python3 -m venv ots && ots/bin/pip install opentimestamps-client==0.8.0
   ots/bin/ots verify "days/$day.json.ots"
   ```

`ots verify` hashes `days/$day.json`, follows the proof to a Bitcoin block, and checks that block with a Bitcoin Core node of your own (a pruned node is enough). It finds a local node by its configuration, or takes one with `ots --bitcoin-node http://USER:PASS@127.0.0.1:8332/ verify ...`. It prints:

- `Success! Bitcoin block ... attests existence as of ...`: the file existed by that date.
- `Pending confirmation in Bitcoin blockchain`: the proof is not in a block yet, which usually takes some hours. Until then it is a promise of the calendars, and proves nothing.
- `File does not match original!`: the file is not the one that was stamped. Do not rely on it.

Without a node, `ots --no-bitcoin verify ...` prints the number of the block and the merkle root it must have, and exits with 1, since it checked nothing. Compare that merkle root with the block in a block explorer: the result is then as good as the explorer.

### What this shows, and what it does not

- A confirmed proof is a latest time: the file, and so each record it lists, existed when the block was made. It is not an earliest time, and not the time of a record.
- The workflow does not check a proof against Bitcoin. It keeps what the calendars answer, and `ots verify` is the check.
- The proof covers the file as it is. A record that whoisAgent.io left out of a file is not shown by it.
- This repository belongs to whoisAgent.io. Its rules refuse a rewrite of the history of `main`, and an administrator could lift them. A clone of your own would show such a change, and a proof made later names a later block.

## Licence

The folder `checker/` is under the Apache License 2.0 (`checker/LICENSE`), Copyright 2026 whoisAgent.io.
