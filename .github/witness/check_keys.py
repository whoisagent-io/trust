"""Checks that the key set the service serves is, byte for byte, the copy in this repository."""

import hashlib
import sys

import common
from download import DownloadFailed, Downloader

KEYS_FILE = "whoisagent-keys.json"
KEYS_PATH = "/.well-known/whoisagent-keys.json"
KEYS_LIMIT_BYTES = 1_000_000


def check_keys(repository, service, downloader):
    """Compare the two key sets and return the problems."""
    problems = common.Problems()
    copy = (repository / KEYS_FILE).read_bytes()
    try:
        served = downloader.get(service + KEYS_PATH, KEYS_LIMIT_BYTES)
    except DownloadFailed as failure:
        problems.add(f"KEY SET NOT CHECKED: {failure}")
        return problems
    if served == copy:
        common.say(f"the served key set equals {KEYS_FILE}: {len(copy)} bytes, SHA-256 {hashlib.sha256(copy).hexdigest()}")
    else:
        problems.add(
            f"KEY SET DIFFERS: the service serves {len(served)} bytes with SHA-256 {hashlib.sha256(served).hexdigest()}, and {KEYS_FILE} "
            f"has {len(copy)} bytes with SHA-256 {hashlib.sha256(copy).hexdigest()}. Trust neither until the difference is explained."
        )
    return problems


if __name__ == "__main__":
    sys.exit(check_keys(common.REPOSITORY, common.SERVICE, Downloader()).exit_code())
