"""The installation profile is the one source of the core's built-in vocabulary (P3)."""

import copy
import unittest
from unittest.mock import patch

from fleet_marshal import core_profile  # noqa: E402
from fleet_marshal.errors import AiLinkError  # noqa: E402
from fleet_marshal.core_profile import (  # noqa: E402
    PRIVATE_PROFILE,
    PUBLIC_PROFILE,
    load_profile,
    parse_profile,
)


def document(module):
    import importlib

    return copy.deepcopy(importlib.import_module(module).PROFILE)


def table_digests():
    """sha256 of every built-in table the profile produces, as the modules build them."""
    import dataclasses
    import hashlib
    import json

    from fleet_marshal import delegation, evidence, marshal_output
    from fleet_marshal.execution_routes import INSTALLED_TRANSPORTS, LEGACY_ENDPOINTS
    from fleet_marshal.inventory import PROFILES
    from fleet_marshal.lanes import INVENTORY_ONLY_LANES, LANES, REFUSED_LANES, SERVED_LIVE_LANES
    from fleet_marshal.topology import LEGACY_PROFILES

    def digest(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"))
                              .encode()).hexdigest()

    return {
        "lanes": digest([dataclasses.asdict(lane) for lane in LANES.values()]),
        "served_live": digest(list(SERVED_LIVE_LANES)),
        "inventory_only": digest(sorted(INVENTORY_ONLY_LANES)),
        "refused": digest(REFUSED_LANES),
        "transports": digest([{**dataclasses.asdict(r), "profiles": list(r.profiles)}
                              for r in INSTALLED_TRANSPORTS.values()]),
        "legacy_endpoints": digest(LEGACY_ENDPOINTS),
        "legacy_profiles": digest(LEGACY_PROFILES),
        "node_profiles": digest([dataclasses.asdict(p) for p in PROFILES.values()]),
        "evidence_policies": digest(evidence.POLICIES),
        "marshal_labels": digest(marshal_output.LABELS),
        **{name: digest(list(getattr(delegation, name)) if name != "LEGACY_GRANT_DEFAULTS"
                        else {key: list(value) if isinstance(value, tuple) else value
                              for key, value in delegation.LEGACY_GRANT_DEFAULTS.items()})
           for name in ("DOMESTIC_TARGET_HOSTS", "DOMESTIC_LANES", "DOMESTIC_EFFECT_ROUTES",
                        "LEGACY_GRANT_DEFAULTS")},
    }


class SelectionTests(unittest.TestCase):
    def test_the_codex_on_mac_adapter_uses_the_profile_endpoint(self):
        from fleet_marshal.adapters.codex_pro import LEGACY_CODEX_ENDPOINT
        from fleet_marshal.lanes import lane_for

        lane = lane_for("codex", core_profile.CODEX_MAC)
        self.assertEqual(LEGACY_CODEX_ENDPOINT, core_profile.PROFILE.lane(lane)["endpoint"])

    def test_the_private_profile_wins_when_installed_and_public_otherwise(self):
        with patch.object(core_profile, "private_profile_installed", return_value=False):
            self.assertEqual(load_profile().source, PUBLIC_PROFILE)
        with patch.object(core_profile, "private_profile_installed", return_value=True), \
                patch.object(core_profile, "PRIVATE_PROFILE", PUBLIC_PROFILE):
            self.assertEqual(load_profile().name, "public")

    def test_a_tree_without_the_private_package_selects_the_public_profile(self):
        # The public export has no fleet_marshal/private directory at all.
        with patch.object(core_profile, "PRIVATE_PROFILE", "fleet_marshal.absent_package.profile"):
            self.assertFalse(core_profile.private_profile_installed())
            self.assertEqual(load_profile().source, PUBLIC_PROFILE)

    def test_the_public_profile_is_consistent(self):
        profile = load_profile(PUBLIC_PROFILE)
        self.assertEqual(profile.name, "public")
        self.assertTrue(any(lane["served_live"] for lane in profile.lanes))


class ConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.value = document(PUBLIC_PROFILE)

    def refused(self, pattern, change):
        value = copy.deepcopy(self.value)
        change(value)
        with self.assertRaisesRegex(AiLinkError, pattern):
            parse_profile(value, "test")

    def test_inconsistent_profiles_are_refused(self):
        cases = {
            "endpoint .* does not reach": lambda v: v["lanes"][0].update(agent="codex",
                                                                         profile="codex-linux"),
            "only an inventory-only lane has no endpoint":
                lambda v: v["lanes"][0].update(endpoint=None),
            "does not run": lambda v: v["transports"][1].update(profiles=["claude-coordinator"]),
            "declared twice": lambda v: v["lanes"].append(copy.deepcopy(v["lanes"][0])),
            "cannot also be a lane":
                lambda v: v["refused_lanes"].update({v["lanes"][0]["name"]: "no"}),
            "evidence_policies must map repositories to policy objects":
                lambda v: v["evidence_policies"].update(demo="invalid"),
            "marshal_legacy_labels must map nonempty aliases to labels":
                lambda v: v["marshal_legacy_labels"].update({"": "node"}),
            "unknown fields": lambda v: v["lanes"][0].update(color="red"),
            "schema must be": lambda v: v.update(schema="install-profile/2"),
            "lowercase name": lambda v: v["lanes"][0].update(name="Bad Name"),
        }
        for pattern, change in cases.items():
            with self.subTest(pattern=pattern):
                self.refused(pattern, change)


if __name__ == "__main__":
    unittest.main()
