"""Exercise the harness itself, including failure paths, on a prebuilt image."""

import contextlib
import io
import os
import re
import unittest
from unittest.mock import patch

import run


class RegistrationTests(unittest.TestCase):
    def test_incomplete_release(self):
        with patch.dict(run.SCENARIOS, dict.fromkeys(run.REQUIRED[:-1], run.smoke), clear=True):
            with patch.dict(os.environ, SCENARIOS="full"):
                with self.assertRaises(ValueError):
                    run.selected()

    def test_invalid_selection(self):
        for names in ("", "smoke,smoke", "smoke,B34", "smoke,"):
            with patch.dict(os.environ, SCENARIOS=names):
                with self.assertRaises(ValueError):
                    run.selected()

    def test_invalid_supplied_image_never_builds(self):
        with patch("run.docker") as docker:
            for image in ("", "latest", "a" * 63, "a" * 65, "g" * 64):
                with patch.dict(os.environ, ADAPTER_IMAGE_ID=image):
                    with self.assertRaises(ValueError):
                        run.image_id()
            docker.assert_not_called()


class ComposeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("ADAPTER_IMAGE_ID"):
            raise RuntimeError("Supply the local production image ID")

    def exercise(self, scenario, outcome):
        output = io.StringIO()
        projects = []

        def injected(project):
            projects.append(project.name)
            scenario(project)

        with (patch.dict(os.environ, SCENARIOS="smoke"),
              patch.dict(run.SCENARIOS, smoke=injected),
              contextlib.redirect_stdout(output),
              contextlib.redirect_stderr(output)):
            code = run.main()

        self.assertEqual(len(projects), 1)
        label = "label=com.docker.compose.project=" + projects[0]
        for cmd in (("ps", "-aq"), ("volume", "ls", "-q"), ("network", "ls", "-q")):
            self.assertFalse(run.docker(*cmd, "--filter", label, check=True).stdout.strip())
        self.assertEqual(code, 0 if outcome == "passed" else 1)
        # Compare as booleans so even a failed redaction check can't print raw output.
        pattern = rf"Testing sha256:[0-9a-f]{{64}}\nsmoke {outcome} [0-9]+\.[0-9]{{2}}s\n"
        self.assertTrue(bool(re.fullmatch(pattern, output.getvalue())))

    def test_fresh_roots(self):
        roots = set()

        def smoke(project):
            run.smoke(project)
            result = project.compose("run", "--rm", "-T", "--no-deps", "runner", "sha256sum",
                                     "/roots/ha.pem", "/roots/dialogs.pem", "/roots/adapter.pem",
                                     check=True)
            roots.update(line.split()[0] for line in result.stdout.splitlines())

        self.exercise(smoke, "passed")
        self.exercise(smoke, "passed")
        self.assertEqual(len(roots), 6)

    def test_failed_assertion(self):
        def fail(project):
            raise AssertionError("private diagnostic")

        self.exercise(fail, "scenario failed")

    def test_unreachable_dependency(self):
        def stop(project):
            project.compose("stop", "-t", "1", "ha-rest", check=True)

        self.exercise(stop, "verify-(dns|refused|timeout) failed")

    def test_unexpected_request(self):
        def extra(project):
            project.compose("run", "--rm", "-T", "--no-deps", "runner", "python", "-I", "-",
                            check=True, input=b"""
import http.client, ssl
ctx = ssl.create_default_context(cafile="/roots/dialogs.pem")
client = http.client.HTTPSConnection("dialogs.yandex.net", context=ctx, timeout=3)
client.request("GET", "/unexpected?private=synthetic")
if client.getresponse().status != 404:
    raise RuntimeError
""")

        self.exercise(extra, "verify-assertion failed")

    def test_timeout(self):
        def stall(project):
            project.compose("run", "--rm", "-T", "--no-deps", "runner", "sleep", "90",
                            timeout=2, check=True)

        self.exercise(stall, "scenario timeout")

    def test_crashed_runner(self):
        def crash(project):
            project.compose("run", "--rm", "-T", "--no-deps", "runner", "python", "-c",
                            "raise SystemExit(137)", check=True)

        self.exercise(crash, "scenario failed")


if __name__ == "__main__":
    unittest.main()
