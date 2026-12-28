"""Public transfer formats shared by the coordinator and node installers."""

import base64
from dataclasses import dataclass
import hashlib
import io
import json
import re
import tarfile

from .linux_node_catalog import LINUX_AGENTS, LOGIN_RE, NODE_NAME_RE, ssh_pin_host, valid_ssh_host
from .node_contract import FAKE_API_KEY, MEM_AVAILABLE_KEY, MIN_TEST_STAND_MEM_MIB, valid_mem_available_floor

TRANSFER_LIMIT = 128 * 1024
ENROLLMENT_FILES = ("manifest.json", "allowed_signers", "transport.pub")


class InstallError(ValueError):
    def __init__(self, message, code=65):
        super().__init__(message)
        self.code = code


def diagnostic(stderr):
    lines = stderr.decode("utf-8", "replace").splitlines()
    for line in reversed(lines):
        if line.startswith("Fleet Marshal: "):
            return "".join(char for char in line if char.isprintable())[:1600]
    return " ".join("".join(char for char in line if char.isprintable()) for line in lines[-6:])[:1600]


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def ed25519(public_key):
    lines = public_key.splitlines()
    fields = lines[0].split() if len(lines) == 1 else ()
    if len(fields) < 2 or fields[0] != b"ssh-ed25519":
        raise InstallError("Expected one Ed25519 public key. Check the transferred key file.")
    try:
        wire = base64.b64decode(fields[1], validate=True)
    except ValueError:
        wire = b""
    prefix = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if not wire.startswith(prefix) or len(wire) != len(prefix) + 32:
        raise InstallError("Invalid Ed25519 public key. Check the key file.")
    return fields[0] + b" " + fields[1]


def fingerprint(public_key):
    wire = base64.b64decode(ed25519(public_key).split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(wire).digest()).decode("ascii").rstrip("=")


def endpoint(host, port):
    if (not valid_ssh_host(host)
            or type(port) is not int or not 1 <= port <= 65535):
        raise InstallError("Invalid SSH endpoint. Check the host and port in the transfer.")
    return ssh_pin_host(host, port)


def transfer_document(data, fields, *, schema_version=1):
    try:
        value = json.loads(data)
    except (ValueError, UnicodeError):
        value = None
    if (not isinstance(value, dict) or set(value) != {"schema_version", "host", "port", *fields}
            or type(value["schema_version"]) is not int or value["schema_version"] != schema_version):
        raise InstallError("Invalid transfer manifest. Regenerate it with marshal install.")
    endpoint(value["host"], value["port"])
    return value


def named_transfer(node_name, release_sha):
    if (not isinstance(node_name, str) or not NODE_NAME_RE.fullmatch(node_name)
            or not isinstance(release_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", release_sha)):
        raise InstallError("Invalid named node or release commit in transfer.")
    return {"name": node_name, "release_sha": release_sha}


def agent_binding(agent, platform):
    if agent == "codex":
        return {}
    if platform != "linux" or agent not in LINUX_AGENTS:
        raise InstallError("Unknown node agent or unsupported platform.")
    return {"agent": agent}


def validate_enrollment_options(agent, share_login=None, install_cli=False, *, platform="linux"):
    if type(install_cli) is not bool:
        raise InstallError("Expected a boolean --install-cli option.")
    if share_login is not None and agent != "claude":
        raise InstallError("--share-login requires --agent claude.")
    if install_cli and (platform != "linux" or agent not in ("claude", "codex")):
        raise InstallError("--install-cli requires a Linux Claude or Codex executor.")
    if share_login is not None and (
        not isinstance(share_login, str) or not LOGIN_RE.fullmatch(share_login)
        or share_login in ("root", "ai-link-claude")
    ):
        raise InstallError("--share-login requires an existing non-root human login.")
    return {**({"share_login": share_login} if share_login is not None else {}),
            **({"install_cli": True} if install_cli else {})}


def test_stand_options(platform, agent, value, fake_api=False, *, share_login=None):
    if fake_api is not False and (fake_api is not True or platform != "linux" or agent != "claude"
                                  or not valid_mem_available_floor(value) or share_login is not None):
        raise InstallError("--test-stand-fake-api requires a Linux Claude test stand declared with "
                           "--test-stand-min-mem and a dedicated executor.")
    if value is None:
        return {}
    if platform != "linux" or agent not in ("codex", "claude"):
        raise InstallError("--test-stand-min-mem requires a Linux Codex or Claude node.")
    if not valid_mem_available_floor(value):
        raise InstallError(f"--test-stand-min-mem requires an integer of at least {MIN_TEST_STAND_MEM_MIB} MiB.")
    return {MEM_AVAILABLE_KEY: value, **({FAKE_API_KEY: True} if fake_api else {})}


def pair_name(node_name, agent):
    return node_name if agent == "codex" else f"{node_name}-{agent}"


def verify_signers(node_name, signers, agent="codex"):
    principal = f"ai-link-control:{pair_name(node_name, agent)}".encode()
    _, separator, key = signers.partition(b" ")
    expected = principal + b" " + ed25519(key) + b"\n"
    if not separator or signers != expected:
        raise InstallError("Use one Ed25519 signer for the enrolled node's exact principal.")


def enrollment_bytes(host, port, signers, transport, *, node_name=None, release_sha=None,
                     platform="linux", agent="codex", share_login=None, install_cli=False,
                     min_mem_available_mib=None, fake_api=False):
    endpoint(host, port)
    ed25519(transport)
    payload = {"allowed_signers": signers, "transport.pub": transport}
    manifest = {"schema_version": 1, "host": host, "port": port,
                "sha256": {name: digest(data) for name, data in payload.items()}}
    extra = {**platform_binding(platform), **agent_binding(agent, platform)}
    extra.update(validate_enrollment_options(agent, share_login, install_cli, platform=platform))
    extra.update(test_stand_options(platform, agent, min_mem_available_mib, fake_api, share_login=share_login))
    if node_name is not None or release_sha is not None or extra:
        manifest.update(named_transfer(node_name, release_sha), schema_version=2, **extra)
        verify_signers(node_name, signers, agent)
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in {"manifest.json": json_bytes(manifest), **payload}.items():
            member = tarfile.TarInfo(name)
            member.mode = 0o600
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return result.getvalue()


@dataclass(frozen=True)
class Enrollment:
    host: str
    port: int
    signers: bytes
    transport: bytes
    node_name: str | None = None
    release_sha: str | None = None
    platform: str = "linux"
    agent: str = "codex"
    share_login: str | None = None
    install_cli: bool = False
    min_mem_available_mib: int | None = None
    fake_api: bool = False


def parse_enrollment(raw):
    contents = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                if (member.name not in ENROLLMENT_FILES or member.name in contents
                        or not member.isfile() or not 0 < member.size <= TRANSFER_LIMIT):
                    raise InstallError("Unsafe enrollment archive. Copy a fresh coordinator export.")
                with archive.extractfile(member) as stream:
                    contents[member.name] = stream.read()
    except (tarfile.TarError, OSError, OverflowError) as error:
        raise InstallError("Unreadable enrollment archive. Copy a fresh coordinator export.") from error
    if set(contents) != set(ENROLLMENT_FILES):
        raise InstallError("Incomplete enrollment archive. Copy it again from the coordinator.")
    document = contents.pop("manifest.json")
    try:
        manifest = json.loads(document)
    except (ValueError, UnicodeError):
        manifest = None
    name = release = share_login = min_mem_available_mib = None
    install_cli = fake_api = False
    agent = "codex"
    platform = "linux"
    if isinstance(manifest, dict) and manifest.get("schema_version") == 2:
        platform = manifest.get("platform", "linux")
        agent = manifest.get("agent", "codex")
        binding = {**platform_binding(platform), **agent_binding(agent, platform)}
        share_login = manifest.get("share_login")
        install_cli = manifest.get("install_cli", False)
        binding.update(validate_enrollment_options(agent, share_login, install_cli, platform=platform))
        min_mem_available_mib = manifest.get(MEM_AVAILABLE_KEY)
        fake_api = manifest.get(FAKE_API_KEY, False)
        binding.update(test_stand_options(platform, agent, min_mem_available_mib, fake_api, share_login=share_login))
        manifest = transfer_document(document, {"sha256", "name", "release_sha", *binding}, schema_version=2)
        name, release = manifest["name"], manifest["release_sha"]
        named_transfer(name, release)
        verify_signers(name, contents["allowed_signers"], agent)
    else:
        manifest = transfer_document(document, {"sha256"})
    if manifest["sha256"] != {name: digest(data) for name, data in contents.items()}:
        raise InstallError("Enrollment member SHA-256 mismatch. Check and copy the archive again.")
    ed25519(contents["transport.pub"])
    return Enrollment(manifest["host"], manifest["port"], contents["allowed_signers"],
                      contents["transport.pub"], name, release, platform, agent, share_login, install_cli,
                      min_mem_available_mib, fake_api)


def read_enrollment(raw):
    enrollment = parse_enrollment(raw)
    return enrollment.host, enrollment.port, enrollment.signers, enrollment.transport


def host_pin(host, port, public_key):
    return endpoint(host, port).encode() + b" " + ed25519(public_key) + b"\n"


def receipt_binding(node_name, release_sha, enrollment_sha):
    if not isinstance(enrollment_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", enrollment_sha):
        raise InstallError("Invalid enrollment SHA-256 in receipt.")
    return {**named_transfer(node_name, release_sha), "enrollment_sha256": enrollment_sha}


def platform_binding(platform):
    if platform == "linux":
        return {}
    if platform == "macos":
        return {"platform": platform}
    raise InstallError("Invalid platform in node enrollment transfer.")


def receipt_bytes(host, port, host_key, *, node_name=None, release_sha=None, enrollment_sha=None,
                  platform="linux", agent="codex"):
    value = {"schema_version": 1, "host": host, "port": port,
             "known_hosts": host_pin(host, port, host_key).decode("ascii")}
    extra = {**platform_binding(platform), **agent_binding(agent, platform)}
    if any(item is not None for item in (node_name, release_sha, enrollment_sha)) or extra:
        value.update(receipt_binding(node_name, release_sha, enrollment_sha), schema_version=2, **extra)
    return json_bytes(value)


def read_receipt(raw, host, port, *, node_name=None, release_sha=None, enrollment_sha=None,
                 expected_pin=None, platform="linux", agent="codex"):
    extra = {**platform_binding(platform), **agent_binding(agent, platform)}
    if any(item is not None for item in (node_name, release_sha, enrollment_sha, expected_pin)) or extra:
        binding = {**receipt_binding(node_name, release_sha, enrollment_sha), **extra}
        if not isinstance(expected_pin, bytes):
            raise InstallError("An approved SSH host pin is required for a named node receipt.")
        receipt = transfer_document(raw, {"known_hosts", *binding}, schema_version=2)
        if any(receipt[key] != value for key, value in binding.items()):
            raise InstallError("Receipt does not match the enrolled name, release or enrollment digest.")
    else:
        receipt = transfer_document(raw, {"known_hosts"})
    if (receipt["host"], receipt["port"]) != (host, port):
        raise InstallError("Receipt is for a different node. Copy the receipt from the enrolled host.")
    pin = receipt["known_hosts"]
    if isinstance(pin, str) and pin.isascii():
        _, _, key = pin.encode().partition(b" ")
        if pin.encode() == host_pin(host, port, key):
            if expected_pin is not None and pin.encode() != expected_pin:
                raise InstallError("Receipt host key differs from the approved SSH pin.")
            return pin.encode()
    raise InstallError("Invalid receipt host pin. Regenerate the receipt on the enrolled node.")
