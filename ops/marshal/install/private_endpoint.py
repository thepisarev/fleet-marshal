"""Select the private deployment contract in an otherwise portable Codex endpoint."""


def stamp_endpoint(data: bytes) -> bytes:
    public = b"private_endpoint_profile=false\n"
    private = b"private_endpoint_profile=true\n"
    lines = data.splitlines(keepends=True)
    bindings = [line for line in lines if line.startswith(b"private_endpoint_profile=")]
    if bindings != [public]:
        raise ValueError("Codex endpoint must have one public installation marker")
    lines[lines.index(public)] = private
    return b"".join(lines)


def stamp_verifier(data: bytes) -> bytes:
    public = b"LEGACY_CODEX_RUNTIME = False\n"
    private = b"LEGACY_CODEX_RUNTIME = True\n"
    lines = data.splitlines(keepends=True)
    bindings = [line for line in lines if line.startswith(b"LEGACY_CODEX_RUNTIME =")]
    if bindings != [public]:
        raise ValueError("Codex verifier must have one public installation marker")
    lines[lines.index(public)] = private
    return b"".join(lines)
