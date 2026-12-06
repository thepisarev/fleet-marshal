"""A refused Pro preflight must name what was short."""
import unittest

from fleet_marshal.core_profile import CODEX_MAC_LABEL
from fleet_marshal.engine import Engine, _codex_crash_summary


class ResourceFailureDetailTests(unittest.TestCase):
    def test_names_failed_checks_and_safe_detail(self):
        receipt = {"checks": {"resources": False, "codex": True, "base_present": True},
                   "facts": {"resource_detail": "worker low on disk"}}
        self.assertEqual(Engine._resource_failure_detail(receipt),
                         "Codex target environment/resource check failed: resources (worker low on disk)")

    def test_free_text_is_never_forwarded(self):
        for detail in ("token=sk-abc\nsecret", "token=sk-abc", "worker low on disk token=sk-abc"):
            receipt = {"checks": {"resources": False, "Weird Key!": False, "sk_abc": False},
                       "facts": {"resource_detail": detail}}
            self.assertEqual(Engine._resource_failure_detail(receipt),
                             "Codex target environment/resource check failed: resources")

    def test_crash_summary_names_unreachable_provider(self):
        text = _codex_crash_summary(b"Codex could not reach OpenAI from provider endpoint (network path to the provider).", 1)
        self.assertIn("provider unreachable from executor", text)

    def test_crash_summary_recognizes_the_legacy_provider_diagnostic(self):
        text = _codex_crash_summary(b"Codex could not reach OpenAI from Pro.", 1)
        self.assertIn(f"provider unreachable from {CODEX_MAC_LABEL}", text)

    def test_empty_receipt_keeps_old_text(self):
        self.assertEqual(Engine._resource_failure_detail({}),
                         "Codex target environment/resource check failed")


if __name__ == "__main__":
    unittest.main()
