"""Stamps each day file that has no proof with the OpenTimestamps client, and upgrades the proofs that are pending.

It runs with the Python of the virtual environment that holds the pinned client (ots-requirements.txt). The client never sees the
repository: it works on copies in a temporary folder, and what it made is read again before it is kept. A proof is called confirmed
when it names a Bitcoin block. That is what the calendar says: only `ots verify`, with a Bitcoin node, checks it.
"""

import hashlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, DeserializationError
from opentimestamps.core.timestamp import DetachedTimestampFile

import common

CLIENT = [str(Path(sys.executable).parent / "ots")]
CALENDAR_SECONDS = 20
CLIENT_SECONDS = 180
STAMP_ATTEMPTS = 3
SECONDS_BETWEEN_ATTEMPTS = 15
RUN_SECONDS = 30 * 60
# A proof is usually confirmed within a day. One that is pending for longer than this needs a person.
PENDING_DAYS = 7
SECONDS_PER_DAY = 24 * 60 * 60


class BadProof(Exception):
    """The bytes are not a proof of the file. The message says why."""


def read_proof(proof, day_file):
    """Return whether the proof is confirmed, or raise BadProof unless it is a proof of exactly these bytes."""
    try:
        detached = DetachedTimestampFile.deserialize(BytesDeserializationContext(proof))
    except (DeserializationError, ValueError, TypeError) as failure:
        raise BadProof(f"it cannot be read ({type(failure).__name__})") from None
    if not isinstance(detached.file_hash_op, OpSHA256) or detached.file_digest != hashlib.sha256(day_file).digest():
        raise BadProof("it is the proof of other bytes")
    kinds = {type(attestation) for _, attestation in detached.timestamp.all_attestations()}
    if BitcoinBlockHeaderAttestation in kinds:
        return True
    if PendingAttestation in kinds:
        return False
    raise BadProof("it has neither a pending nor a Bitcoin attestation")


def run_client(client, *arguments):
    """Run the client and print what it says. Its exit code is only a hint: a pending proof makes `ots upgrade` exit 1."""
    try:
        result = subprocess.run(
            [*client, "--no-cache", *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=CLIENT_SECONDS, check=False
        )
    except subprocess.TimeoutExpired:
        common.say(f"ots: stopped after {CLIENT_SECONDS} seconds")
        return
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        common.say("ots: " + line)


def stamp(client, day, day_file, options):
    """Return a new proof of the day file, or None."""
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / f"{day}.json"
        copy.write_bytes(day_file)
        run_client(client, "stamp", "--timeout", str(CALENDAR_SECONDS), *options, str(copy))
        made = Path(folder) / f"{day}.json.ots"
        return made.read_bytes() if made.is_file() else None


def upgrade(client, day, proof, options):
    """Return the proof as the client left it: the same bytes when nothing is new."""
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / f"{day}.json.ots"
        copy.write_bytes(proof)
        run_client(client, *options, "upgrade", "--timeout", str(CALENDAR_SECONDS), str(copy))
        return copy.read_bytes() if copy.is_file() else proof


def last_added(repository, day):
    """Return when a proof of the day was last added to the history, in Unix time, or None when there never was one."""
    path = f"{common.DAYS_FOLDER}/{day}.json.ots"
    added = common.run_git(repository, "log", "-1", "--no-renames", "--diff-filter=A", "--format=%ct", "--", path).stdout.strip()
    return int(added) if added else None


def stamp_day(repository, client, day, options, attempts_apart, problems):
    """Make the proof of a day that has none."""
    if last_added(repository, day) is not None:
        common.notice(f"{day} had a proof that was removed. It is stamped again, and the new proof has a later time.")
    day_file = common.day_path(repository, day).read_bytes()
    reason = "the client made no proof"
    for attempt in range(1, STAMP_ATTEMPTS + 1):
        proof = stamp(client, day, day_file, options)
        if proof:
            try:
                read_proof(proof, day_file)
                common.install_new_file(common.proof_path(repository, day), proof)
                common.say(f"stamped {day}")
                return
            except BadProof as failure:
                reason = f"the client made a bad proof: {failure}"
        if attempt < STAMP_ATTEMPTS:
            time.sleep(attempts_apart)
    problems.add(f"DAY NOT STAMPED: {day} has no proof yet, and the next run tries again: {reason}")


def upgrade_day(repository, client, day, options, now, problems):
    """Look for the confirmation of a proof that may be pending. A confirmed proof is never touched."""
    path = common.proof_path(repository, day)
    day_file, proof = common.day_path(repository, day).read_bytes(), path.read_bytes()
    try:
        if read_proof(proof, day_file):
            return
    except BadProof as failure:
        problems.add(f"BAD PROOF: days/{day}.json.ots is not a proof of days/{day}.json: {failure}")
        return
    upgraded = upgrade(client, day, proof, options)
    try:
        if read_proof(upgraded, day_file):
            replacement = path.with_name(f".{path.name}.part")
            replacement.write_bytes(upgraded)
            replacement.replace(path)
            common.say(f"the proof of {day} is confirmed")
            return
    except BadProof as failure:
        problems.add(f"BAD UPGRADE: the upgraded proof of {day} was not kept: {failure}")
        return
    since = last_added(repository, day)
    if since is not None and now - since > PENDING_DAYS * SECONDS_PER_DAY:
        problems.add(f"PROOF STILL PENDING: the proof of {day} is older than {PENDING_DAYS} days. Remove days/{day}.json.ots to have the day stamped again.")


def stamp_days(repository, client, now, stamp_options=(), upgrade_options=(), attempts_apart=SECONDS_BETWEEN_ATTEMPTS, run_seconds=RUN_SECONDS):
    """Stamp and upgrade the days that need it, and return the problems."""
    problems = common.Problems()
    deadline = time.monotonic() + run_seconds
    held = common.held_days(repository)
    with_proof = [day for day in held if common.proof_path(repository, day).exists()]
    without_proof = [day for day in held if day not in with_proof]
    for day in without_proof + with_proof:
        if time.monotonic() > deadline:
            problems.add(f"OUT OF TIME: the proofs of {day} and of the days after it were left for the next run.")
            break
        if day in without_proof:
            stamp_day(repository, client, day, stamp_options, attempts_apart, problems)
        else:
            upgrade_day(repository, client, day, upgrade_options, now, problems)
    return problems


if __name__ == "__main__":
    sys.exit(stamp_days(common.REPOSITORY, CLIENT, time.time()).exit_code())
