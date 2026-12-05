import unittest
from unittest.mock import patch

from .task_process_census import snapshot


class TaskProcessCensusTests(unittest.TestCase):
    def test_runner_and_descendants_only(self):
        listing = """\
 1 0 200 Tue Dec  1 10:00:00 2026 /sbin/launchd
31 10 500 Wed Dec  2 12:05:11 2026 /opt/provider
32 31 100 Wed Dec  2 12:05:11 2026 /opt/bin/tool with spaces
10  1 250 Wed Dec  2 12:05:10 2026 /bin/bash
11  1 300 Wed Dec  2 12:05:10 2026 /opt/unrelated
"""
        with patch("subprocess.check_output", return_value=listing):
            tree = snapshot(10)
            with self.assertRaises(SystemExit):
                snapshot(17)
        self.assertEqual({identity[2]: rss for identity, rss in tree.items()},
                         {"bash": 250, "provider": 500, "tool with spaces": 100})
