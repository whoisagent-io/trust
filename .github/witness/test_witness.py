"""Tests of the daily witness, against a web server, a git remote and a calendar of their own on this machine. Nothing leaves it.

Run on Linux, from the root of the repository, with git and curl:

    python3 -m unittest discover -s .github/witness -v

The tests of the proofs run the real client, so they need the packages of ots-requirements.txt, and are skipped without them.
"""

import contextlib
import datetime
import http.server
import io
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import check_keys
import common
import pull_days
import record_days
from download import DownloadFailed, Downloader

try:
    import otsclient  # noqa: F401
    import stamp_days
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
    from opentimestamps.core.op import OpSHA256
    from opentimestamps.core.serialize import BytesSerializationContext
    from opentimestamps.core.timestamp import Timestamp
except ImportError:
    stamp_days = None

NOW = datetime.datetime(2026, 12, 25, 1, 23, tzinfo=datetime.timezone.utc)
CLIENT = [sys.executable, "-c", "from otsclient.ots import main; main()"]


def day_file(day, records='"sha256:' + "a" * 64 + '"'):
    return f'{{"v":1,"day":"{day}","hash":"sha256","records":[{records}],"withdrawn":[]}}\n'.encode()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.asked.append(self.path)
        answer = self.server.answers.get(self.path, (404, "application/xml", b"<Error/>"))
        if callable(answer):
            answer(self)
            return
        status, content_type, body = answer
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.server.answers["POST"](self)

    def log_message(self, *arguments):
        pass


class QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class WitnessTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        environment = {
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.test",
            "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.test",
        }
        before = dict(os.environ)
        os.environ.pop(record_days.TOKEN_VARIABLE, None)
        os.environ.update(environment)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(before)))

        self.remote = self.folder / "remote.git"
        self.git(self.folder, "init", "--quiet", "--bare", "--initial-branch=main", str(self.remote))
        self.repository = self.clone("work")
        (self.repository / ".gitattributes").write_bytes((common.REPOSITORY / ".gitattributes").read_bytes())
        (self.repository / check_keys.KEYS_FILE).write_bytes(b'{"keys":[]}\n')
        (self.repository / common.START_DAY_FILE).parent.mkdir(parents=True)
        self.set_start("2026-12-22")
        self.commit_all(self.repository, "first")
        self.git(self.repository, "push", "--quiet", "origin", "main")

        self.server = QuietServer(("127.0.0.1", 0), Handler)
        self.server.answers, self.server.asked = {}, []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.service = f"http://127.0.0.1:{self.server.server_port}"
        self.log = ""

    def git(self, folder, *arguments):
        return subprocess.run(["git", *arguments], cwd=folder, check=True, capture_output=True).stdout.decode()

    def clone(self, name):
        self.git(self.folder, "clone", "--quiet", str(self.remote), name)
        self.git(self.folder / name, "checkout", "--quiet", "-B", "main")
        return self.folder / name

    def commit_all(self, repository, message):
        self.git(repository, "add", "-A")
        self.git(repository, "commit", "--quiet", "-m", message)

    def set_start(self, text):
        (self.repository / common.START_DAY_FILE).write_bytes(text.encode())

    def serve(self, *days):
        for day in days:
            self.server.answers[f"/anchor/{day}.json"] = (200, "application/json", day_file(day))

    def held(self, day):
        return common.day_path(self.repository, day).read_bytes()

    def logged(self, action, *arguments, **options):
        """Run a script's function, keep what it printed, and return the problems it found."""
        with contextlib.redirect_stdout(io.StringIO()) as out:
            problems = action(*arguments, **options)
        self.log = out.getvalue()
        for line in self.log.splitlines():
            self.assertRegex(line, r"^(witness: |::error::|::notice::)")
            self.assertNotIn("##[", line)
        return problems.found

    def pull(self, now=NOW, seconds=20):
        downloader = Downloader(seconds_between_attempts=0, download_seconds=seconds)
        return self.logged(pull_days.pull_days, self.repository, self.service, downloader, now)

    def record(self):
        return self.logged(record_days.record_days, self.repository, seconds_between_attempts=0)

    def assert_one_problem(self, problems, text):
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(text, problems[0])


class DaysTest(WitnessTest):
    def test_a_backlog_is_pulled_byte_for_byte(self):
        self.serve("2026-12-22", "2026-12-24")
        odd = b'{ "day":"2026-12-23",  "v":1, "records":[] , "withdrawn":[],"hash":"sha256"}\n'
        self.server.answers["/anchor/2026-12-23.json"] = (200, "application/json; charset=utf-8", odd)
        self.assertEqual(self.pull(), [])
        self.assertEqual(common.held_days(self.repository), ["2026-12-22", "2026-12-23", "2026-12-24"])
        self.assertEqual(self.held("2026-12-23"), odd)
        self.assertEqual(self.pull(), [])

    def test_a_missing_day_in_the_middle_fails_and_holds_back_no_other_day(self):
        self.serve("2026-12-22", "2026-12-24")
        self.assert_one_problem(self.pull(), "DAY MISSING: the file of 2026-12-23")
        self.assertEqual(common.held_days(self.repository), ["2026-12-22", "2026-12-24"])
        self.serve("2026-12-23")
        self.assertEqual(self.pull(), [])
        self.assertEqual(len(common.held_days(self.repository)), 3)

    def list_days(self, text):
        (self.repository / common.DAYS_WITHOUT_A_FILE).write_bytes(text.encode())

    def test_a_listed_day_without_a_file_fails_no_later_run(self):
        self.set_start("2026-12-20")
        self.serve("2026-12-21", "2026-12-22", "2026-12-23", "2026-12-24")
        self.assert_one_problem(self.pull(), "DAY MISSING: the file of 2026-12-20")
        self.list_days("# a comment\n\n2026-12-20 the run of the service failed and was not made again in time\n")
        self.assertEqual(self.pull(), [])
        self.assertFalse(common.day_path(self.repository, "2026-12-20").exists())

    def test_the_list_hides_no_day_that_can_have_a_file(self):
        self.serve("2026-12-22", "2026-12-23")
        self.list_days("2026-12-24 too early\n")
        problems = self.pull()
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("DAY LISTED TOO EARLY: the file of 2026-12-24", problems[0])
        self.assertIn("DAY MISSING: the file of 2026-12-24", problems[1])
        self.serve("2026-12-24")
        self.assert_one_problem(self.pull(), "DAY LISTED TOO EARLY")
        self.assertEqual(self.held("2026-12-24"), day_file("2026-12-24"))

    def test_a_day_can_be_listed_from_the_moment_its_file_cannot_come(self):
        self.serve("2026-12-23", "2026-12-24")
        self.list_days("2026-12-22 it expired\n")
        self.assertEqual(self.pull(), [], "3 days after the day began")
        before = datetime.datetime(2026, 12, 24, 23, 59, tzinfo=datetime.timezone.utc)
        self.assertIn("DAY LISTED TOO EARLY", self.pull(now=before)[0])

    def test_a_listed_day_that_is_held_or_served_is_told(self):
        self.serve("2026-12-22", "2026-12-23", "2026-12-24")
        self.assertEqual(self.pull(), [])
        self.record()
        self.list_days("2026-12-22 wrong\n")
        self.assert_one_problem(self.pull(), "DAY LISTED AND HELD: 2026-12-22")
        common.day_path(self.repository, "2026-12-22").unlink()
        problems = self.pull()
        self.assertTrue(any("DAY LOST: 2026-12-22" in problem for problem in problems), problems)
        self.set_start("2026-12-20")
        self.serve("2026-12-20", "2026-12-21", "2026-12-22")
        self.git(self.repository, "checkout", "--quiet", "--", "days")
        self.list_days("2026-12-20 wrong\n")
        self.assert_one_problem(self.pull(), "DAY LISTED AND SERVED: 2026-12-20")
        self.assertFalse(common.day_path(self.repository, "2026-12-20").exists())

    def test_a_list_that_is_not_understood_hides_no_day(self):
        self.serve("2026-12-22", "2026-12-23", "2026-12-24")
        for line in ("2026-12-22", "2026-12-22 ", "22.12.2026 lost", "2026-02-30 lost", "all of them"):
            with self.subTest(line):
                self.list_days(line + "\n")
                self.assert_one_problem(self.pull(), "LIST NOT UNDERSTOOD: line 1")
        self.list_days("2026-12-01 before the first file\n")
        self.assert_one_problem(self.pull(), "DAY LISTED AND NOT DUE: 2026-12-01")

    def test_old_days_are_not_all_downloaded_again_and_each_has_its_turn(self):
        start = datetime.date(2026, 12, 22)
        days = pull_days.days_between(start, start + datetime.timedelta(days=99))
        self.serve(*days)
        first = datetime.datetime(2027, 4, 1, 1, 23, tzinfo=datetime.timezone.utc)
        self.assertEqual(pull_days.last_day_due(first).isoformat(), days[-1])
        self.assertEqual(self.pull(now=first), [])
        self.record()
        turns = {}
        for later in range(pull_days.COMPARE_CYCLE_DAYS):
            due = pull_days.last_day_due(first + datetime.timedelta(days=later))
            compared = [day for day in days if pull_days.is_compared(day, due)]
            self.assertLessEqual(len(compared), pull_days.DAYS_COMPARED_DAILY + 4)
            for day in compared:
                turns[day] = turns.get(day, 0) + 1
        self.assertEqual(sorted(turns), days, "a day was never compared in a whole cycle")
        self.server.asked.clear()
        self.assertEqual(self.pull(now=first), [])
        asked = [path.removeprefix("/anchor/").removesuffix(".json") for path in self.server.asked]
        self.assertEqual(sorted(asked), [day for day in days if pull_days.is_compared(day, pull_days.last_day_due(first))])
        self.assertIn(days[-1], asked)
        self.assertNotIn(days[-8], asked)

    def test_an_old_day_that_was_changed_here_is_told_in_every_run(self):
        self.serve("2026-12-22", "2026-12-23", "2026-12-24")
        self.assertEqual(self.pull(), [])
        self.record()
        common.day_path(self.repository, "2026-12-22").write_bytes(b"changed\n")
        later = pull_days.last_day_due(NOW + datetime.timedelta(days=10))
        self.assertFalse(pull_days.is_compared("2026-12-22", later))
        problems = self.pull(now=NOW + datetime.timedelta(days=10))
        self.assertTrue(any("DAY CHANGED HERE: 2026-12-22" in problem for problem in problems), problems)

    def test_a_day_that_differs_is_told_and_never_overwritten(self):
        self.serve("2026-12-22", "2026-12-23", "2026-12-24")
        self.pull()
        self.server.answers["/anchor/2026-12-22.json"] = (200, "application/json", day_file("2026-12-22", ""))
        self.assert_one_problem(self.pull(), "DAY DIFFERS")
        self.assertEqual(self.held("2026-12-22"), day_file("2026-12-22"))
        del self.server.answers["/anchor/2026-12-22.json"]
        self.assert_one_problem(self.pull(), "DAY NOT COMPARED: 2026-12-22")
        self.assertEqual(self.held("2026-12-22"), day_file("2026-12-22"))

    def test_malformed_files_are_not_kept(self):
        self.set_start("2026-12-24")
        good = day_file("2026-12-24")
        cases = {
            "empty": b"", "cut": good[:60], "cut with a line break": good[:60] + b"\n", "no line break": good[:-1], "two lines": good + good,
            "carriage return": good[:-1] + b"\r\n", "another day": day_file("2026-12-23"), "version 2": good.replace(b'"v":1', b'"v":2'),
            "version true": good.replace(b'"v":1', b'"v":true'), "version 1.0": good.replace(b'"v":1', b'"v":1.0'), "a list": b"[1]\n",
            "day twice": good.replace(b'"v":1', b'"v":1,"day":"2026-12-24"'), "not UTF-8": b"\xff\xfe\n", "UTF-16": good.decode().encode("utf-16"),
            "deep": b"[" * 200000 + b"\n", "NaN": good.replace(b"[]", b"NaN"), "page": b"<!doctype html>\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.server.answers["/anchor/2026-12-24.json"] = (200, "application/json", body)
                self.assert_one_problem(self.pull(), "DAY MISSING")
                self.assertEqual(common.held_days(self.repository), [])

    def test_answers_that_are_not_the_file(self):
        self.set_start("2026-12-24")
        self.serve("2026-12-24")
        good = self.server.answers["/anchor/2026-12-24.json"]
        self.server.answers["/elsewhere"] = good

        def redirect(handler):
            handler.send_response(302)
            handler.send_header("Location", "/elsewhere")
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        def cut_short(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(good[2]) + 10))
            handler.end_headers()
            handler.wfile.write(good[2])
            handler.close_connection = True

        def drip(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.end_headers()
            for _ in range(100):
                handler.wfile.write(b" ")
                time.sleep(0.2)

        cases = {
            "answered 302": redirect, "answered 503": (503, "application/json", good[2]), "answered 403": (403, "application/xml", b""),
            "content type is text/html": (200, "text/html", good[2]), "curl failed with code 18": cut_short, "curl failed with code 28": drip,
        }
        for expected, answer in cases.items():
            with self.subTest(expected):
                self.server.answers["/anchor/2026-12-24.json"] = answer
                self.assert_one_problem(self.pull(seconds=1), expected)
                self.assertNotIn("/elsewhere", self.server.asked)
                self.assertEqual(common.held_days(self.repository), [])

    def test_a_file_over_the_limit_is_stopped(self):
        sent = []

        def declared(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", "5000000")
            handler.end_headers()

        def endless(handler):
            handler.send_response(200)
            handler.send_header("Transfer-Encoding", "chunked")
            handler.end_headers()
            while sum(sent) < 200_000_000:
                handler.wfile.write(b"2710\r\n" + b"a" * 10000 + b"\r\n")
                sent.append(10000)

        for answer in (declared, endless):
            self.server.answers["/big"] = answer
            with self.assertRaisesRegex(DownloadFailed, "over 1000000 bytes"):
                Downloader(seconds_between_attempts=0).get(self.service + "/big", 1_000_000)
        self.assertLess(sum(sent), 100_000_000)
        with self.assertRaisesRegex(pull_days.NotADayFile, "over"):
            pull_days.check_day_file(bytes(pull_days.DAY_FILE_LIMIT_BYTES + 1), "2026-12-24")

    def test_a_service_that_is_down_is_not_asked_for_ever(self):
        self.set_start("2026-01-01")
        for day in pull_days.days_between(datetime.date(2026, 1, 1), datetime.date(2026, 12, 24)):
            self.server.answers[f"/anchor/{day}.json"] = (500, "text/plain", b"")
        self.assertEqual(len(self.pull()), 358)
        self.assertEqual(len(self.server.asked), 15)

    def test_what_is_served_cannot_write_to_the_log(self):
        self.set_start("2026-12-24")
        body = b'{"v":1,"day":"\\n::warning::x ##[add-mask]y"}\n'
        for content_type in ("application/json", "::set-output name=a::b ##[error]%0A\x1b[31m$(id)"):
            self.server.answers["/anchor/2026-12-24.json"] = (200, content_type, body)
            self.assertEqual(len(self.pull()), 1)
            for forbidden in ("warning", "%", "#", "[", "\x1b", "$"):
                self.assertNotIn(forbidden, self.log)

    def test_the_day_that_is_due(self):
        at = lambda *time_of_day: datetime.datetime(2026, 12, 25, *time_of_day, tzinfo=datetime.timezone.utc)  # noqa: E731
        self.assertEqual(str(pull_days.last_day_due(at(0, 5))), "2026-12-23")
        self.assertEqual(str(pull_days.last_day_due(at(0, 59))), "2026-12-23")
        self.assertEqual(str(pull_days.last_day_due(at(1, 0))), "2026-12-24")
        self.assertEqual(str(pull_days.last_day_due(at(23, 59))), "2026-12-24")

    def test_the_start_day(self):
        self.serve("2026-12-22", "2026-12-23", "2026-12-24")
        self.set_start("")
        self.assertEqual(self.pull(), [])
        self.assertIn("::notice::No start day", self.log)
        self.assertEqual(self.server.asked, [])
        for text in ("2026-12-32", "yesterday", "2026-12-22 2026-12-23", "\ufeff2026-12-22", "$(id)"):
            self.set_start(text)
            self.assert_one_problem(self.pull(), "START DAY NOT UNDERSTOOD")
        self.set_start("2027-12-22")
        self.assert_one_problem(self.pull(), "START DAY TOO FAR AHEAD")
        self.set_start("2026-12-26\n")
        self.assertEqual(self.pull(), [])
        self.set_start("2026-12-23\n")
        self.assertEqual(self.pull(), [])
        self.assertEqual(common.held_days(self.repository), ["2026-12-23", "2026-12-24"])

    def test_a_start_day_that_is_cleared_or_moved_hides_no_day(self):
        self.serve("2026-12-22", "2026-12-23", "2026-12-24")
        self.pull(NOW - datetime.timedelta(days=2))
        self.set_start("")
        self.assert_one_problem(self.pull(), "START DAY MISSING")
        self.set_start("2026-12-24")
        self.assert_one_problem(self.pull(), "START DAY MOVED")
        self.assertEqual(common.held_days(self.repository), ["2026-12-22", "2026-12-23", "2026-12-24"])

    def test_a_day_that_was_removed_or_changed_here_is_told_until_its_first_version_is_back(self):
        self.serve("2026-12-22", "2026-12-23", "2026-12-24")
        self.pull()
        self.record()
        path = common.day_path(self.repository, "2026-12-23")
        self.git(self.repository, "rm", "--quiet", "days/2026-12-23.json")
        self.git(self.repository, "commit", "--quiet", "-m", "remove")
        self.assert_one_problem(self.pull(), "DAY LOST: 2026-12-23")
        self.assertFalse(path.exists())
        other = day_file("2026-12-23", "")
        path.write_bytes(other)
        self.commit_all(self.repository, "another version")
        self.server.answers["/anchor/2026-12-23.json"] = (200, "application/json", other)
        self.assert_one_problem(self.pull(), "DAY CHANGED HERE: 2026-12-23")
        path.write_bytes(day_file("2026-12-23"))
        self.commit_all(self.repository, "back")
        self.serve("2026-12-23")
        self.assertEqual(self.pull(), [])


class KeysTest(WitnessTest):
    def test_the_key_set(self):
        check = lambda: self.logged(check_keys.check_keys, self.repository, self.service, Downloader(seconds_between_attempts=0))  # noqa: E731
        self.assert_one_problem(check(), "KEY SET NOT CHECKED")
        self.server.answers[check_keys.KEYS_PATH] = (200, "application/json", b'{"keys":[]}\n')
        self.assertEqual(check(), [])
        self.server.answers[check_keys.KEYS_PATH] = (200, "application/json", b'{"keys":[]}')
        self.assert_one_problem(check(), "KEY SET DIFFERS")


class RecordTest(WitnessTest):
    def write_days(self, repository, *days):
        for day in days:
            common.install_new_file(common.day_path(repository, day), day_file(day))

    def test_new_days_are_committed_as_the_workflow_and_pushed(self):
        self.assertEqual(self.record(), [])
        self.assertIn("nothing new", self.log)
        self.write_days(self.repository, "2026-12-22", "2026-12-23")
        (self.repository / "stray.txt").write_text("not for the history")
        self.git(self.repository, "config", "core.autocrlf", "true")
        self.assertEqual(self.record(), [])
        self.assertEqual(self.git(self.remote, "show", "main:days/2026-12-22.json").encode(), day_file("2026-12-22"))
        self.assertEqual(self.git(self.remote, "show", "--format=", "--name-only", "main").split(), ["days/2026-12-22.json", "days/2026-12-23.json"])
        who = "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>"
        self.assertEqual(self.git(self.remote, "log", "-1", "--format=%an <%ae>|%cn <%ce>|%s", "main").strip(), f"{who}|{who}|days: 2026-12-22.json, 2026-12-23.json")
        attribute = self.git(self.repository, "check-attr", "text", "--", "days/2026-12-22.json", "days/2026-12-22.json.ots")
        self.assertEqual(attribute.count("text: unset"), 2)

    def test_main_moved(self):
        other = self.clone("other")
        (other / "note.txt").write_text("another push")
        self.write_days(other, "2026-12-22")
        self.commit_all(other, "another push")
        self.git(other, "push", "--quiet", "origin", "main")
        self.write_days(self.repository, "2026-12-22", "2026-12-23")
        self.assertEqual(self.record(), [])
        self.assertIn("push 1 failed", self.log)
        self.assertEqual(self.git(self.remote, "ls-tree", "--name-only", "main", "days/").split(), ["days/2026-12-22.json", "days/2026-12-23.json"])
        self.assertIn("note.txt", self.git(self.remote, "ls-tree", "--name-only", "main"))

    def test_main_moved_to_something_that_does_not_fit(self):
        other = self.clone("other")
        common.install_new_file(common.day_path(other, "2026-12-22"), day_file("2026-12-22", ""))
        self.commit_all(other, "another file for the day")
        self.git(other, "push", "--quiet", "origin", "main")
        before = self.git(self.remote, "rev-parse", "main")
        self.write_days(self.repository, "2026-12-22")
        self.assert_one_problem(self.record(), "NOT PUSHED: main moved")
        self.assertEqual(self.git(self.remote, "rev-parse", "main"), before)
        self.assertFalse((self.repository / ".git" / "rebase-merge").exists())

    def test_a_push_that_never_works(self):
        self.git(self.repository, "config", "remote.origin.url", str(self.folder / "nowhere"))
        self.write_days(self.repository, "2026-12-22")
        self.assert_one_problem(self.record(), "NOT PUSHED: 5 pushes failed")

    def test_a_changed_or_removed_day_is_never_recorded(self):
        self.write_days(self.repository, "2026-12-22", "2026-12-23")
        self.record()
        common.day_path(self.repository, "2026-12-22").write_bytes(b"other\n")
        common.day_path(self.repository, "2026-12-23").unlink()
        self.write_days(self.repository, "2026-12-24")
        (self.repository / "days" / "x$(id).json").write_text("x") if os.name != "nt" else None
        problems = self.record()
        self.assertEqual(len(problems), 2 if os.name == "nt" else 3)
        self.assertEqual(self.git(self.remote, "show", "--format=", "--name-only", "main").split(), ["days/2026-12-24.json"])

    def test_the_token_is_in_no_argument_and_no_output(self):
        os.environ[record_days.TOKEN_VARIABLE] = "secret-token"
        self.write_days(self.repository, "2026-12-22")
        self.assertEqual(self.record(), [])
        self.assertNotIn("secret-token", self.log + self.git(self.repository, "config", "--list"))
        self.assertIn("basic ", record_days.push_environment()["GIT_CONFIG_VALUE_0"])


@unittest.skipIf(stamp_days is None, "the packages of ots-requirements.txt are not here")
class ProofTest(WitnessTest):
    """The real client against a calendar of our own, which answers as a public one does."""

    day = "2026-12-22"

    def setUp(self):
        super().setUp()
        common.install_new_file(common.day_path(self.repository, self.day), day_file(self.day))
        self.path = common.proof_path(self.repository, self.day)
        self.confirmed = False
        self.server.answers["POST"] = self.take_digest

    def answer(self, handler, timestamp):
        context = BytesSerializationContext()
        timestamp.serialize(context)
        body = context.getbytes()
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def take_digest(self, handler):
        timestamp = Timestamp(handler.rfile.read(int(handler.headers["Content-Length"])))
        timestamp.attestations.add(PendingAttestation(self.service))
        self.server.answers["/timestamp/" + timestamp.msg.hex()] = lambda later: self.give_timestamp(later, timestamp.msg)
        self.answer(handler, timestamp)

    def give_timestamp(self, handler, message):
        if not self.confirmed:
            body = b"Pending confirmation in Bitcoin blockchain"
            handler.send_response(404)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return
        timestamp = Timestamp(message)
        timestamp.ops.add(OpSHA256()).attestations.add(BitcoinBlockHeaderAttestation(900000))
        self.answer(handler, timestamp)

    def stamp(self, now=None, client=CLIENT, calendar=None, **options):
        calendar = calendar or self.service
        return self.logged(
            stamp_days.stamp_days, self.repository, client, now or time.time(), stamp_options=("-c", calendar, "-m", "1"),
            upgrade_options=("--no-default-whitelist", "-l", calendar), attempts_apart=0, **options,
        )

    def is_confirmed(self):
        return stamp_days.read_proof(self.path.read_bytes(), self.held(self.day))

    def test_from_a_new_day_to_a_confirmed_proof(self):
        self.assertEqual(self.stamp(), [])
        self.assertFalse(self.is_confirmed())
        self.assertEqual(self.record(), [])
        pending = self.path.read_bytes()
        self.assertEqual(self.stamp(), [])
        self.assertIn("Pending confirmation in Bitcoin blockchain", self.log)
        self.assertEqual(self.path.read_bytes(), pending)
        self.confirmed = True
        self.assertEqual(self.stamp(), [])
        self.assertTrue(self.is_confirmed())
        self.assertEqual(self.record(), [])
        self.assertEqual(self.git(self.remote, "show", "--format=%s", "--name-status", "main").split(), ["days:", "2026-12-22.json.ots", "M", "days/2026-12-22.json.ots"])
        self.server.asked.clear()
        kept = self.path.read_bytes()
        self.assertEqual(self.stamp(), [])
        self.assertEqual((self.path.read_bytes(), self.server.asked), (kept, []))
        self.assertEqual(sorted(entry.name for entry in self.path.parent.iterdir()), ["2026-12-22.json", "2026-12-22.json.ots"])

    def test_calendars_that_are_down(self):
        self.assert_one_problem(self.stamp(calendar="http://127.0.0.1:9"), "DAY NOT STAMPED")
        self.assertFalse(self.path.exists())
        self.assertEqual(self.held(self.day), day_file(self.day))
        self.assertEqual(self.stamp(), [])
        self.assertEqual(self.stamp(calendar="http://127.0.0.1:9"), [])
        self.assertFalse(self.is_confirmed())

    def test_a_proof_of_other_bytes_is_told_and_kept(self):
        self.stamp()
        proof = self.path.read_bytes()
        for bad in (proof.replace(proof[33:40], b"\0" * 7), proof[:-3], b"", b"not a proof"):
            self.path.write_bytes(bad)
            self.assert_one_problem(self.stamp(), "BAD PROOF")
            self.assertEqual(self.path.read_bytes(), bad)

    def test_a_proof_that_never_confirms(self):
        self.stamp()
        self.record()
        self.assertEqual(self.stamp(now=time.time() + 6 * 86400), [])
        self.assert_one_problem(self.stamp(now=time.time() + 8 * 86400), "PROOF STILL PENDING")
        self.git(self.repository, "rm", "--quiet", "days/2026-12-22.json.ots")
        self.git(self.repository, "commit", "--quiet", "-m", "stamp again")
        self.assertEqual(self.stamp(), [])
        self.assertIn("::notice::2026-12-22 had a proof that was removed", self.log)
        self.assertEqual(self.record(), [])
        self.assertTrue(self.path.exists())

    def test_a_client_that_breaks_or_hangs(self):
        self.assert_one_problem(self.stamp(client=[sys.executable, "-c", "print('::error::x %0A')"]), "DAY NOT STAMPED")
        before = stamp_days.CLIENT_SECONDS
        self.addCleanup(setattr, stamp_days, "CLIENT_SECONDS", before)
        stamp_days.CLIENT_SECONDS = 0.5
        self.assert_one_problem(self.stamp(client=[sys.executable, "-c", "import time; time.sleep(60)"]), "DAY NOT STAMPED")
        self.assert_one_problem(self.stamp(run_seconds=-1), "OUT OF TIME")


if __name__ == "__main__":
    unittest.main()
