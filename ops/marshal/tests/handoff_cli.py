"""Run the repository's handoff CLI against a single temporary fixture."""

import os
import runpy
import sys
from pathlib import Path


def refuse(reason: str) -> None:
    raise SystemExit(f"handoff fixture: {reason}")


def main() -> None:
    root, fixture_config, fixture_socket, script, *args = sys.argv[1:]
    root = Path(root).resolve(strict=True)

    def fixture_path(value: str | Path, label: str) -> Path:
        path = Path(value)
        resolved = path.resolve()
        if not path.is_absolute() or not resolved.is_relative_to(root):
            refuse(f"{label} is outside the temporary directory")
        return resolved

    config_path = Path(fixture_config)
    fixture_path(config_path, "config")
    if not config_path.is_file():
        refuse("fixture config is missing")
    endpoint = fixture_path(fixture_socket, "agent socket") if fixture_socket else None
    if endpoint is not None and not endpoint.is_socket():
        refuse("fixture agent socket is missing")
    override = os.environ.get("AI_LINK_AGENT_SOCKET")
    if override and fixture_path(override, "AI_LINK_AGENT_SOCKET") != endpoint:
        refuse("AI_LINK_AGENT_SOCKET does not name the fixture agent socket")

    def only_fixture_socket(event: str, args: tuple) -> None:
        if event == "socket.connect":
            address = args[1]
            if (
                endpoint is None
                or not isinstance(address, str)
                or fixture_path(address, "socket destination") != endpoint
            ):
                refuse("connection does not target the fixture agent socket")

    sys.addaudithook(only_fixture_socket)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from fleet_marshal import config, group_refresh, inventory

    # Pin the test process before the entry point imports any config consumers.
    # The production config selector always gives /etc precedence over HOME.
    config.config_path = lambda: config_path
    settings = config.load_config()
    expected_backend = "agent-only" if endpoint is not None else "local-ledger"
    if (
        settings.owner is not None
        or settings.control != {"backend": expected_backend}
        or settings.trust_environment
    ):
        refuse("config does not select the fixture backend")
    fixture_path(settings.state_dir, "state directory")
    if settings.registry is None:
        refuse("fixture registry is missing from config")
    fixture_path(settings.registry, "registry")
    if settings.node_state_dir is not None:
        fixture_path(settings.node_state_dir, "node state directory")
    if endpoint is not None:
        agent = settings.agent or {}
        if agent.get("transport") != "unix":
            refuse("config does not select a Unix agent socket")
        if fixture_path(agent["socket"], "config agent socket") != endpoint:
            refuse("config does not name the fixture agent socket")
    elif settings.agent is not None:
        refuse("local ledger fixture does not use an agent transport")

    # Installed group refresh can re-exec the script outside this launcher.
    group_refresh.refresh_assigned_group = lambda *args: None
    inventory.installed_inventory_path = lambda: None
    sys.argv = [script, *args]
    runpy.run_path(script, run_name="__main__")


if __name__ == "__main__":
    main()
