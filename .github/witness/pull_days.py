"""Pulls the day files that are due into days/, compares every one that is held with the history, and some of them with the service."""

import datetime
import hashlib
import json
import re
import sys

import common
from download import DownloadFailed, Downloader, NotFound

DAY_FILE_LIMIT_BYTES = 100_000_000 - 1
DAY_FILE_VERSION = 1
# The service makes the file of a day from 00:20 UTC of the next day. Before 01:00 the file of yesterday is not missed yet.
HOURS_UNTIL_DUE = 1
# A start day that is further ahead than this is a mistyped year, and would switch the witness off without a word.
START_DAYS_AHEAD = 7
# The service can make the file of a day until 3 days after the day began, and never after that.
DAYS_A_FILE_CAN_COME = 3
# The files of the newest days are compared with the service in every run, and an older one each time its age is a multiple of the cycle,
# so that a run does not download everything that is held. Every file is compared with the history in every run.
DAYS_COMPARED_DAILY = 7
COMPARE_CYCLE_DAYS = 30

ADDED_ENTRY = re.compile(rb":[0-7]+ [0-7]+ [0-9a-f]+ ([0-9a-f]+) A\d*\t(.+)")


class NotADayFile(Exception):
    """The bytes are not the file of the day. The message says why."""


def last_day_due(now):
    """Return the newest day whose file must be there at the time now, which is in UTC."""
    return (now - datetime.timedelta(hours=HOURS_UNTIL_DUE)).date() - datetime.timedelta(days=1)


def refuse_twice(pairs):
    """Make a JSON object, and refuse one that names a member twice: two readers could read it differently."""
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("a member is there twice")
    return members


def refuse_constant(name):
    raise ValueError(f"{name} is not JSON")


def check_day_file(body, day):
    """Raise NotADayFile unless body is one line of JSON of version 1 for the day. What it lists is the checker's to read."""
    if len(body) > DAY_FILE_LIMIT_BYTES:
        raise NotADayFile(f"it is over {DAY_FILE_LIMIT_BYTES} bytes")
    if not body.endswith(b"\n") or body.count(b"\n") != 1 or b"\r" in body:
        raise NotADayFile("it is not one line that ends in a line break")
    try:
        content = json.loads(body.decode("utf-8"), object_pairs_hook=refuse_twice, parse_constant=refuse_constant)
    except (ValueError, RecursionError) as failure:
        raise NotADayFile(f"it is not valid JSON ({failure})") from None
    if not isinstance(content, dict):
        raise NotADayFile("it is not a JSON object")
    version = content.get("v")
    if type(version) is not int or version != DAY_FILE_VERSION:
        raise NotADayFile(f"its version is not {DAY_FILE_VERSION}")
    if content.get("day") != day:
        raise NotADayFile("it names another day")


def first_versions(repository):
    """Return, for each day that was ever added on this branch, the id of the content it was first added with."""
    log = common.run_git(
        repository, "log", "--reverse", "--topo-order", "--full-history", "-m", "--no-renames", "--diff-filter=A", "--format=", "--raw", "--no-abbrev",
        "--", common.DAYS_FOLDER + "/",
    ).stdout
    first = {}
    for line in log.splitlines():
        entry = ADDED_ENTRY.fullmatch(line)
        day = common.day_of_file(entry[2].decode("utf-8", "replace").removeprefix(common.DAYS_FOLDER + "/")) if entry else None
        if day:
            first.setdefault(day, entry[1].decode("ascii"))
    return first


def check_history(repository, held, problems):
    """Check each day that was ever recorded against its first content, and return the days of the history."""
    recorded = first_versions(repository)
    for day, first in sorted(recorded.items()):
        if day not in held:
            problems.add(f"DAY LOST: {day} was in this repository and is gone. Bring back its first version from the history; it is not pulled again.")
            continue
        now = common.run_git(repository, "hash-object", "--no-filters", "--", str(common.day_path(repository, day))).stdout.decode("ascii").strip()
        if now != first:
            problems.add(f"DAY CHANGED HERE: {day} is not the file that was first recorded. Bring back its first version from the history.")
    return set(recorded)


def read_start_day(repository, known_days, last_due, problems):
    """Return the start day, or None when there is none to work from: a file that is empty is no problem until a day is held."""
    text = (repository / common.START_DAY_FILE).read_bytes().decode("utf-8", "replace").strip()
    if not text:
        if known_days:
            problems.add("START DAY MISSING: it is empty, and this repository holds days already.")
        else:
            common.notice(f"No start day is set in {common.START_DAY_FILE}, so no day file is due.")
        return None
    if not common.is_day(text):
        problems.add("START DAY NOT UNDERSTOOD: the file must hold one date written yyyy-mm-dd, or nothing.")
        return None
    start = datetime.date.fromisoformat(text)
    if start > last_due + datetime.timedelta(days=1 + START_DAYS_AHEAD):
        problems.add(f"START DAY TOO FAR AHEAD: {text} is more than {START_DAYS_AHEAD} days from now.")
        return None
    if known_days and text > min(known_days):
        problems.add(f"START DAY MOVED: {text} is after {min(known_days)}, which this repository holds, so a day between them could be missed.")
        return datetime.date.fromisoformat(min(known_days))
    return start


def read_days_without_a_file(repository, known_days, start, today, problems):
    """Return the days of the public list that will never have a file. A line that cannot be right is a problem, and hides no day."""
    path = repository / common.DAYS_WITHOUT_A_FILE
    if not path.is_file():
        return set()
    listed = set()
    for number, line in enumerate(path.read_bytes().decode("utf-8", "replace").splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        day, _, why = line.partition(" ")
        if not common.is_day(day) or not why.strip():
            problems.add(f"LIST NOT UNDERSTOOD: line {number} of {common.DAYS_WITHOUT_A_FILE} is not a date, a space and a reason.")
        elif day in known_days:
            problems.add(f"DAY LISTED AND HELD: {day} is listed as a day that will never have a file, and this repository holds or held one.")
        elif datetime.date.fromisoformat(day) < start:
            problems.add(f"DAY LISTED AND NOT DUE: {day} is before the start day, so its file is not missed.")
        elif (today - datetime.date.fromisoformat(day)).days < DAYS_A_FILE_CAN_COME:
            problems.add(f"DAY LISTED TOO EARLY: the file of {day} can still come.")
        else:
            listed.add(day)
    return listed


def check_day_without_a_file(service, downloader, day, problems):
    """Say so when the service serves a file for a day of the list. It is not recorded: a person decides what it is."""
    try:
        downloader.get(f"{service}/anchor/{day}.json", DAY_FILE_LIMIT_BYTES)
    except NotFound:
        return
    except DownloadFailed as failure:
        common.say(f"the service did not say whether it has a file for {day}, a day of the list: {failure}")
        return
    problems.add(f"DAY LISTED AND SERVED: {day} is listed as a day that will never have a file, and the service serves one.")


def is_compared(day, last_due):
    """Say whether the file of a day that is held is compared with the service in this run."""
    age = (last_due - datetime.date.fromisoformat(day)).days
    return age < DAYS_COMPARED_DAILY or age % COMPARE_CYCLE_DAYS == 0


def days_between(first, last):
    """Return the days from first to last, both included, as text."""
    return [(first + datetime.timedelta(days=offset)).isoformat() for offset in range((last - first).days + 1)]


def pull_day(repository, service, downloader, day, problems):
    """Pull the file of one day that is not held."""
    try:
        body = downloader.get(f"{service}/anchor/{day}.json", DAY_FILE_LIMIT_BYTES, "application/json")
        check_day_file(body, day)
    except (DownloadFailed, NotADayFile) as failure:
        problems.add(f"DAY MISSING: the file of {day} was not recorded: {failure}")
        return
    common.install_new_file(common.day_path(repository, day), body)
    common.say(f"pulled {day}: {len(body)} bytes, SHA-256 {hashlib.sha256(body).hexdigest()}")


def compare_day(repository, service, downloader, day, problems):
    """Compare the file of one day that is held with the one the service serves. Nothing is written, whatever comes out."""
    held = common.day_path(repository, day).read_bytes()
    try:
        served = downloader.get(f"{service}/anchor/{day}.json", DAY_FILE_LIMIT_BYTES)
    except DownloadFailed as failure:
        problems.add(f"DAY NOT COMPARED: {day} is held here, and the served file could not be read: {failure}")
        return False
    if served != held:
        problems.add(
            f"DAY DIFFERS: the service serves {len(served)} bytes with SHA-256 {hashlib.sha256(served).hexdigest()} for {day}, and this repository "
            f"holds {len(held)} bytes with SHA-256 {hashlib.sha256(held).hexdigest()}. The file here was not changed."
        )
        return False
    return True


def pull_days(repository, service, downloader, now):
    """Do the work of one run on the day files, and return the problems."""
    problems = common.Problems()
    held = common.held_days(repository)
    recorded = check_history(repository, held, problems)
    last_due = last_day_due(now)
    start = read_start_day(repository, recorded | set(held), last_due, problems)
    if start:
        without_a_file = read_days_without_a_file(repository, recorded | set(held), start, now.date(), problems)
        # The missing days come first: a day that is not recorded yet has no witness at all.
        for day in days_between(start, last_due):
            if day not in held and day not in recorded and day not in without_a_file:
                pull_day(repository, service, downloader, day, problems)
        for day in sorted(without_a_file):
            check_day_without_a_file(service, downloader, day, problems)
    compared = [day for day in held if is_compared(day, last_due)]
    equal = sum(compare_day(repository, service, downloader, day, problems) for day in compared)
    common.say(
        f"{equal} of the {len(compared)} days compared in this run equal what the service serves; {len(held)} days were held before it, "
        f"and the newest day due is {last_due}"
    )
    return problems


if __name__ == "__main__":
    sys.exit(pull_days(common.REPOSITORY, common.SERVICE, Downloader(), datetime.datetime.now(datetime.timezone.utc)).exit_code())
