"""Downloads one file of the service with curl, which is on every GitHub-hosted runner, with a limit on everything."""

import subprocess
import tempfile
import time
from pathlib import Path

CONNECT_SECONDS = 20
DOWNLOAD_SECONDS = 300
ATTEMPTS = 3
SECONDS_BETWEEN_ATTEMPTS = 10
FAILURES_IN_A_ROW = 5
RUN_SECONDS = 60 * 60
CURL_FILE_TOO_LARGE = 63


class DownloadFailed(Exception):
    """The file could not be read. The message says why."""


class NotFound(DownloadFailed):
    """The service answered 404."""


class Downloader:
    """Downloads files, and stops asking a service that does not answer, so that a long list of days ends in time."""

    def __init__(self, seconds_between_attempts=SECONDS_BETWEEN_ATTEMPTS, download_seconds=DOWNLOAD_SECONDS, run_seconds=RUN_SECONDS):
        self.seconds_between_attempts = seconds_between_attempts
        self.download_seconds = download_seconds
        self.deadline = time.monotonic() + run_seconds
        self.failures_in_a_row = 0

    def get(self, url, limit, content_type=None):
        """Return the exact bytes at url, at most limit of them, or raise DownloadFailed. Only a status of 200 is an answer: a redirect is not followed."""
        if self.failures_in_a_row >= FAILURES_IN_A_ROW:
            raise DownloadFailed(f"not asked for, since {FAILURES_IN_A_ROW} downloads in a row failed")
        if time.monotonic() > self.deadline:
            raise DownloadFailed("not asked for, since the time for the downloads of this run is over")
        for attempt in range(1, ATTEMPTS + 1):
            try:
                body = self._get_once(url, limit, content_type)
                self.failures_in_a_row = 0
                return body
            except _WorthAnotherTry as failure:
                reason = str(failure)
            except DownloadFailed:
                self.failures_in_a_row = 0
                raise
            if attempt < ATTEMPTS:
                time.sleep(self.seconds_between_attempts)
        self.failures_in_a_row += 1
        raise DownloadFailed(f"{reason}, {ATTEMPTS} times")

    def _get_once(self, url, limit, content_type):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "body"
            scheme = url.partition(":")[0]
            result = subprocess.run(
                [
                    "curl", "-q", "--silent", "--show-error", "--globoff", "--noproxy", "*",
                    "--proto", f"={scheme}", "--max-redirs", "0",
                    "--connect-timeout", str(CONNECT_SECONDS), "--max-time", str(self.download_seconds),
                    "--max-filesize", str(limit), "--output", str(target),
                    "--write-out", "%{http_code} %{content_type}", "--url", url,
                ],
                stdin=subprocess.DEVNULL, capture_output=True, check=False,
            )
            if result.returncode == CURL_FILE_TOO_LARGE:
                raise DownloadFailed(f"the file is over {limit} bytes")
            if result.returncode != 0:
                raise _WorthAnotherTry(f"curl failed with code {result.returncode} ({result.stderr.decode('utf-8', 'replace').strip()})")
            status, _, served_type = result.stdout.decode("utf-8", "replace").partition(" ")
            if status == "404":
                raise NotFound("the service answered 404")
            if status == "429" or status.startswith("5"):
                raise _WorthAnotherTry(f"the service answered {status}")
            if status != "200":
                raise DownloadFailed(f"the service answered {status}, and only 200 is an answer")
            if content_type and served_type.partition(";")[0].strip().lower() != content_type:
                raise DownloadFailed(f"the content type is {served_type or 'missing'}, not {content_type}")
            size = target.stat().st_size if target.exists() else 0
            if size > limit:
                raise DownloadFailed(f"the file is over {limit} bytes")
            return target.read_bytes() if size else b""


class _WorthAnotherTry(DownloadFailed):
    """A failure that may pass by itself."""
