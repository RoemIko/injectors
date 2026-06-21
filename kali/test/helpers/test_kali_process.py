import unittest
from unittest.mock import patch

from kali.helpers import kali_process


class TestKaliProcess(unittest.TestCase):
    @patch("kali.helpers.kali_process.subprocess.run")
    def test_run_returns_stdout_stderr_rc(self, mock_run):
        mock_run.return_value.stdout = "out"
        mock_run.return_value.stderr = "err"
        mock_run.return_value.returncode = 0
        out, err, rc = kali_process.run(["echo", "hi"])
        self.assertEqual((out, err, rc), ("out", "err", 0))

    @patch("kali.helpers.kali_process.subprocess.run")
    def test_run_timeout_returns_sentinel(self, mock_run):
        import subprocess

        mock_run.side_effect = subprocess.TimeoutExpired(cmd="x", timeout=300)
        out, err, rc = kali_process.run(["sleep", "999"], timeout=300)
        self.assertEqual(rc, -1)
        self.assertIn("timed out", err)


if __name__ == "__main__":
    unittest.main()
