"""Commits what the run added to days/, and pushes it to main. Nothing else is ever committed.

A new day file, a new proof and a changed proof are recorded. A day file that was changed or removed is a problem and is not.
"""

import base64
import os
import sys
import time

import common

REMOTE = "origin"
BRANCH = "main"
IDENTITY = ("github-actions[bot]", "41898282+github-actions[bot]@users.noreply.github.com")
PUSH_ATTEMPTS = 5
SECONDS_BETWEEN_ATTEMPTS = 5
NAMES_IN_SUBJECT = 3
TOKEN_VARIABLE = "GITHUB_TOKEN"
PROOF_ENDING = ".ots"


def push_environment():
    """Give the token of the job to the git commands that talk to GitHub, by their environment: it is in no argument and in no file."""
    token = os.environ.get(TOKEN_VARIABLE)
    if not token:
        return {}
    login = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {login}",
    }


def identity_environment():
    name, email = IDENTITY
    return {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email, "TZ": "UTC"}


def files_to_record(repository, problems):
    """Return the paths under days/ that may be committed, in order."""
    status = common.run_git(repository, "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all", "--", common.DAYS_FOLDER).stdout
    allowed = []
    for entry in filter(None, status.decode("utf-8", "surrogateescape").split("\0")):
        code, path = entry[:2], entry[3:]
        name = path.removeprefix(common.DAYS_FOLDER + "/")
        is_proof = name.endswith(PROOF_ENDING)
        known_name = common.day_of_file(name.removesuffix(PROOF_ENDING)) is not None
        if known_name and (code == "??" or (is_proof and code == " M")):
            allowed.append(path)
        else:
            problems.add(f"NOT RECORDED: {path} has the state {code.strip()}, which this workflow never records.")
    return sorted(allowed)


def message_of(paths):
    """Write the commit message: the names in the subject when they are few, and all of them below it when they are not."""
    names = [path.removeprefix(common.DAYS_FOLDER + "/") for path in paths]
    if len(names) <= NAMES_IN_SUBJECT:
        return "days: " + ", ".join(names)
    return f"days: {len(names)} files\n\n" + "\n".join("- " + name for name in names)


def push(repository, seconds_between_attempts, problems):
    """Push main. When it was refused, put the commit on top of what main is now and push again. Nothing is ever forced."""
    environment = {**push_environment(), **identity_environment()}
    for attempt in range(1, PUSH_ATTEMPTS + 1):
        pushed = common.run_git(repository, "push", REMOTE, f"HEAD:refs/heads/{BRANCH}", environment=environment, check=False)
        if pushed.returncode == 0:
            return True
        common.say(f"push {attempt} failed: {pushed.stderr.decode('utf-8', 'replace').strip()}")
        if attempt == PUSH_ATTEMPTS:
            break
        time.sleep(seconds_between_attempts * attempt)
        if common.run_git(repository, "fetch", "--no-tags", REMOTE, f"refs/heads/{BRANCH}", environment=environment, check=False).returncode != 0:
            continue
        rebased = common.run_git(repository, "-c", "commit.gpgsign=false", "rebase", "FETCH_HEAD", environment=environment, check=False)
        if rebased.returncode != 0:
            common.run_git(repository, "rebase", "--abort", check=False)
            problems.add("NOT PUSHED: main moved, and the new commit does not fit on top of it. The next run starts from main again.")
            return False
    problems.add(f"NOT PUSHED: {PUSH_ATTEMPTS} pushes failed. The next run does this work again.")
    return False


def record_days(repository, seconds_between_attempts=SECONDS_BETWEEN_ATTEMPTS):
    """Commit and push what is new, and return the problems."""
    problems = common.Problems()
    paths = files_to_record(repository, problems)
    if not paths:
        common.say("nothing new to record")
        return problems
    common.run_git(repository, "add", "--", *paths)
    common.run_git(repository, "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", message_of(paths), environment=identity_environment())
    if push(repository, seconds_between_attempts, problems):
        commit = common.run_git(repository, "rev-parse", "HEAD").stdout.decode("ascii").strip()
        common.say(f"recorded {len(paths)} files in {commit}")
    return problems


if __name__ == "__main__":
    sys.exit(record_days(common.REPOSITORY).exit_code())
