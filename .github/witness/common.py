"""What the scripts of the daily witness share: where things are, what is printed, which days are held, and git.

Everything that comes from outside (a served file, a header, the output of a program that talks to a server) is data. It is never
given to a shell, and never printed as it is: see printable().
"""

import datetime
import os
import re
import string
import subprocess
from pathlib import Path

SERVICE = "https://whoisagent.io"
REPOSITORY = Path(__file__).resolve().parents[2]
DAYS_FOLDER = "days"
START_DAY_FILE = ".github/witness/start-day.txt"
DAYS_WITHOUT_A_FILE = ".github/witness/days-without-a-file.txt"

# A whitelist, so that no character with a meaning to the log of GitHub Actions (%, #, [, a line break, an escape) gets through.
PRINTABLE = frozenset(string.ascii_letters + string.digits + " .,;:/_-+=()'@")
LONGEST_PRINTED = 400

DAY_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def printable(text):
    """Return text that is safe to print: other characters become a question mark, and a long text is cut."""
    safe = "".join(character if character in PRINTABLE else "?" for character in str(text)[: LONGEST_PRINTED + 1])
    return safe if len(safe) <= LONGEST_PRINTED else safe[:LONGEST_PRINTED] + "..."


def say(text):
    """Print one line of the log."""
    print("witness: " + printable(text), flush=True)


def notice(text):
    """Print a line that GitHub shows on the page of the run."""
    print("::notice::" + printable(text), flush=True)


class Problems:
    """The problems of a run. One problem never stops the work on the other days: it makes the run fail at its end."""

    def __init__(self):
        self.found = []

    def add(self, text):
        self.found.append(text)
        print("::error::" + printable(text), flush=True)

    def exit_code(self):
        return 1 if self.found else 0


def is_day(text):
    """Say whether text is a real date written yyyy-mm-dd."""
    if not DAY_PATTERN.fullmatch(text):
        return False
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def day_of_file(name):
    """Return the day of the name of a day file (<day>.json), or None for any other name."""
    day, dot, extension = name.partition(".")
    return day if dot and extension == "json" and is_day(day) else None


def held_days(repository):
    """Return the days that have a file in the working tree, in order."""
    folder = Path(repository) / DAYS_FOLDER
    if not folder.is_dir():
        return []
    return sorted(day for entry in folder.iterdir() if (day := day_of_file(entry.name)) and entry.is_file() and not entry.is_symlink())


def day_path(repository, day):
    return Path(repository) / DAYS_FOLDER / f"{day}.json"


def proof_path(repository, day):
    return Path(repository) / DAYS_FOLDER / f"{day}.json.ots"


def install_new_file(path, data):
    """Write a file that must not exist yet, whole or not at all, so that a run that is killed leaves no part of one."""
    path.parent.mkdir(exist_ok=True)
    partial = path.with_name(f".{path.name}.part")
    partial.write_bytes(data)
    try:
        os.link(partial, path)
    finally:
        partial.unlink()


def run_git(repository, *arguments, environment=None, check=True):
    """Run git without a shell and without a prompt, and return its result with the output as bytes. A failure is said, and raised."""
    result = subprocess.run(
        ["git", *arguments],
        cwd=repository,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", **(environment or {})},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if check and result.returncode != 0:
        say(f"git {arguments[0]} failed: {result.stderr.decode('utf-8', 'replace').strip()}")
        result.check_returncode()
    return result
