"""Offline tests for the retries of registry operations through transient failures.

No network or Docker is needed; pauses are recorded instead of slept.
"""

import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from tools import pipeline
from tools import registry
from tools import retention
from tools import transient


def http_error(status, body=b""):
    return urllib.error.HTTPError("https://ghcr.io/v2/", status, "status", {}, io.BytesIO(body))


class Flaky:
    """Raise the given errors in turn, then return result."""

    def __init__(self, errors, result="done"):
        self.errors = list(errors)
        self.result = result
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return self.result


class WithRetriesTests(unittest.TestCase):
    def setUp(self):
        self.pauses = []
        environment = patch.dict(os.environ, {}, clear=False)
        environment.start()
        self.addCleanup(environment.stop)
        for name in ("RETRY_ATTEMPTS", "RETRY_DELAY"):
            os.environ.pop(name, None)

    def retry(self, operation, **kwargs):
        with redirect_stderr(io.StringIO()) as stderr:
            result = transient.with_retries("Operation", operation, sleep=self.pauses.append, **kwargs)
        return result, stderr.getvalue()

    def test_transient_failures_are_retried_with_growing_pauses(self):
        operation = Flaky([urllib.error.URLError("EOF"), http_error(503), subprocess.CalledProcessError(1, "skopeo")])
        result, stderr = self.retry(operation)
        self.assertEqual(result, "done")
        self.assertEqual(operation.calls, 4)
        self.assertEqual(self.pauses, [30, 60, 90])
        self.assertIn("attempt 1 of 5", stderr)

    def test_definite_answers_fail_at_once(self):
        for error in (http_error(401), http_error(403), http_error(404), ValueError("invalid manifest")):
            with self.subTest(error=error):
                operation = Flaky([error])
                with self.assertRaises(type(error)):
                    self.retry(operation)
                self.assertEqual(operation.calls, 1)
        self.assertEqual(self.pauses, [])

    def test_failure_that_outlasts_every_attempt_keeps_its_error(self):
        operation = Flaky([http_error(502)] * 5)
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.retry(operation)
        self.assertEqual(caught.exception.code, 502)
        self.assertEqual(operation.calls, 5)
        self.assertEqual(self.pauses, [30, 60, 90, 120])

    def test_environment_and_arguments_set_attempts_and_pause(self):
        os.environ.update(RETRY_ATTEMPTS="2", RETRY_DELAY="0")
        operation = Flaky([ConnectionResetError()] * 2)
        with self.assertRaises(ConnectionResetError):
            self.retry(operation)
        self.assertEqual((operation.calls, self.pauses), (2, [0]))
        self.pauses.clear()
        operation = Flaky([TimeoutError()])
        self.assertEqual(self.retry(operation, delay=60)[0], "done")
        self.assertEqual(self.pauses, [60])

    def test_invalid_settings_are_rejected(self):
        for name, value in (("RETRY_ATTEMPTS", "0"), ("RETRY_ATTEMPTS", "-1"), ("RETRY_DELAY", "1.5"), ("RETRY_DELAY", "")):
            with self.subTest(name=name, value=value), patch.dict(os.environ, {name: value}):
                operation = Flaky([])
                with self.assertRaises(ValueError):
                    self.retry(operation)
                self.assertEqual(operation.calls, 0)


class RegistryRetryTests(unittest.TestCase):
    def setUp(self):
        sleep = patch.object(transient.time, "sleep")
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)

    def response(self, document):
        stream = io.BytesIO(json.dumps(document).encode())
        stream.headers = {}
        return stream

    def test_registry_request_is_retried_through_server_errors(self):
        urlopen = Flaky([http_error(503), urllib.error.URLError("EOF")], self.response({"tags": ["latest"]}))
        with patch.object(registry.urllib.request, "urlopen", side_effect=urlopen), redirect_stderr(io.StringIO()):
            document, _ = registry.registry_json("https://ghcr.io/v2/carvvf/rabbitmq-docker/tags/list", "Bearer token")
        self.assertEqual(document, {"tags": ["latest"]})
        self.assertEqual(urlopen.calls, 3)

    def test_missing_package_reaches_the_caller_at_once(self):
        body = json.dumps({"errors": [{"code": "NAME_UNKNOWN"}]}).encode()
        urlopen = Flaky([http_error(404, body)])
        with patch.object(registry.urllib.request, "urlopen", side_effect=urlopen):
            with self.assertRaises(urllib.error.HTTPError):
                registry.registry_json("https://ghcr.io/v2/carvvf/rabbitmq-docker/tags/list", "Bearer token")
        self.assertEqual(urlopen.calls, 1)
        self.sleep.assert_not_called()


CLEAN_REPORT = {"SchemaVersion": 2, "Metadata": {"OS": {"Family": "ubuntu"}},
                "Results": [{"Target": "image (ubuntu)", "Class": "os-pkgs", "Type": "ubuntu"}]}


class PipelineRetryTests(unittest.TestCase):
    def setUp(self):
        sleep = patch.object(transient.time, "sleep")
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)
        stderr = redirect_stderr(io.StringIO())
        stderr.__enter__()
        self.addCleanup(stderr.__exit__, None, None, None)

    def test_copy_is_retried_with_the_push_pause(self):
        run = Flaky([subprocess.CalledProcessError(1, "skopeo")] * 2)
        with patch.object(pipeline, "run", side_effect=run):
            pipeline.copy_image("oci-archive:/work/candidate.oci.tar", "docker://ghcr.io/carvvf/rabbitmq-docker:1", Path("/tmp"))
        self.assertEqual(run.calls, 3)
        self.assertEqual([call.args[0] for call in self.sleep.call_args_list], [60, 120])

    def test_manifest_read_is_retried_but_not_the_platform_check(self):
        index = json.dumps({"manifests": [{"platform": {"os": "linux", "architecture": "arm64"}}]})
        run = Flaky([subprocess.CalledProcessError(1, "docker")], subprocess.CompletedProcess([], 0, index))
        with patch.object(pipeline, "run", side_effect=run):
            with self.assertRaisesRegex(ValueError, "exactly linux/amd64"):
                pipeline.verify_platform("ghcr.io/carvvf/rabbitmq-docker:1")
        self.assertEqual(run.calls, 2)

    def test_repeated_scan_leaves_the_report_of_the_last_attempt(self):
        attempts = []

        def trivy(command, stdout, check):
            attempts.append(command)
            if len(attempts) == 1:
                stdout.write('{"partial": ')
                raise subprocess.CalledProcessError(1, command)
            stdout.write(json.dumps(CLEAN_REPORT))

        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "trivy.json"
            with patch.object(pipeline.subprocess, "run", side_effect=trivy):
                findings = pipeline.scan("ghcr.io/carvvf/rabbitmq-docker:1", report, "trivy")
            self.assertEqual(json.loads(report.read_text()), CLEAN_REPORT)
        self.assertEqual(findings, [])
        self.assertEqual(len(attempts), 2)


class RetentionManifestRetryTests(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {"RETRY_ATTEMPTS": "3", "RETRY_DELAY": "0"})
        environment.start()
        self.addCleanup(environment.stop)

    def test_manifest_closure_read_recovers_after_a_registry_failure(self):
        child = "sha256:" + "2" * 64
        index = json.dumps({"schemaVersion": 2, "manifests": [{"digest": child}]})
        run = Flaky([subprocess.CalledProcessError(1, "docker")],
                    subprocess.CompletedProcess([], 0, index))
        with patch.object(retention, "run", side_effect=run), redirect_stderr(io.StringIO()):
            self.assertEqual(retention.manifest_children("sha256:" + "1" * 64), [child])
        self.assertEqual(run.calls, 2)

    def test_exhausted_manifest_reads_propagate_the_registry_error(self):
        error = subprocess.CalledProcessError(1, "docker")
        run = Flaky([error] * 3)
        with patch.object(retention, "run", side_effect=run), redirect_stderr(io.StringIO()):
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                retention.manifest_children("sha256:" + "1" * 64)
        self.assertIs(caught.exception, error)
        self.assertEqual(run.calls, 3)

    def test_manifest_validation_is_not_retried(self):
        run = Flaky([], subprocess.CompletedProcess([], 0, '{"schemaVersion": 1}'))
        with patch.object(retention, "run", side_effect=run):
            with self.assertRaisesRegex(ValueError, "Unsupported manifest schema"):
                retention.manifest_children("sha256:" + "1" * 64)
        self.assertEqual(run.calls, 1)


if __name__ == "__main__":
    unittest.main()
