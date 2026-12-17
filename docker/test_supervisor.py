# SPDX-License-Identifier: Apache-2.0
"""Run with python3 -m unittest docker.test_supervisor."""

import os
import signal
import sys
import unittest

from docker.launch import StartupError, Supervisor


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
        self.supervisor = Supervisor()
        self.addCleanup(self.supervisor.close)

    def test_hung_probe_has_deadline(self):
        with self.assertRaisesRegex(StartupError, "did not become ready"):
            self.supervisor.ready("hung", [sys.executable, "-c", "import time; time.sleep(5)"], {}, 0.3)

    def test_signal_interrupts_readiness(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(sig=sig):
                self.supervisor.stopping = False
                cmd = [sys.executable, "-c", f"import os; os.kill({os.getpid()}, {int(sig)})"]
                with self.assertRaises(InterruptedError):
                    self.supervisor.ready("signal", cmd, {}, 3)
