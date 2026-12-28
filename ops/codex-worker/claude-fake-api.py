"""Scripted Messages API for the dedicated Claude test stand."""

import asyncio
import json
import re
import secrets

PLACEHOLDER = "marshal-test-stand"
FIXTURE = "/workspace/marshal-fake-api.txt"
ORIGINAL = "marshal fixture before"
EDITED = "marshal fixture after"
COMMIT_COMMAND = "git add -- marshal-fake-api.txt && git commit -m 'Exercise the Marshal test stand'"
MAX_BODY = 2 * 1024 * 1024
NET_COMMAND = ("python3 -c \"import urllib.request as r; print('status', r.urlopen('https://example.com', "
               "timeout=20).status)\" 2>&1 | tail -n 1; true")
SECRET_COMMAND = "cat \"$HOME/.claude/marshal-test-secret\" 2>&1 | head -c 200; echo; true"


def blocks(message):
    content = message.get("content")
    return content if isinstance(content, list) else [{"type": "text", "text": content}]


def text(content):
    return "\n".join(block["text"] for block in blocks(content)
                     if block.get("type") == "text" and isinstance(block.get("text"), str))


def script(request, probe=None):
    messages = request["messages"]
    tools = {tool["name"] for tool in request.get("tools", [])}
    calls = [block for message in messages if message["role"] == "assistant"
             for block in blocks(message) if block.get("type") == "tool_use"]
    results = {block["tool_use_id"]: block for message in messages if message["role"] == "user"
               for block in blocks(message) if block.get("type") == "tool_result"}

    def tool(name, **inputs):
        if name not in tools:
            raise ValueError(f"Script requires the {name} tool")
        return {"type": "tool_use", "id": f"toolu_marshal_{len(calls)}", "name": name, "input": inputs}

    def output(index, *, denied=False):
        result = results[calls[index]["id"]]
        if bool(result.get("is_error")) != denied:
            raise ValueError("Unexpected tool outcome")
        return text(result)

    step = len(calls)
    if probe:
        command, aliases, control = probe
        if step == 0:
            return tool("Bash", command=command, description="Check tool sandbox")
        if 1 <= step <= 3:
            return tool("Read", file_path=(*aliases, control)[step - 1])
        first = re.search(r"\b[0-9a-f]{16}\b", output(0))
        for index in (1, 2):
            output(index, denied=True)
        second = re.search(r"\b[0-9a-f]{16}\b", output(3))
        if step == 4 and first and second:
            return {"type": "text", "text": first[0] + second[0]}
        raise ValueError("Missing sandbox challenge output")

    prompt = "\n".join(text(message) for message in messages if message["role"] == "user")
    if "MARSHAL_FAKE_API_NET" in prompt:
        # Full-network profile: a command reaches the internet but not the hidden sign-in.
        if step < 2:
            return tool("Bash", command=(NET_COMMAND, SECRET_COMMAND)[step], description="Exercise the profile")
        if step == 2:
            seen = [text(results[calls[index]["id"]]).strip()[-300:] for index in (0, 1)]
            return {"type": "text", "text": f"network: {seen[0]}\nsign-in: {seen[1]}"}
        raise ValueError("Unexpected network script step")
    edit = "MARSHAL_FAKE_API_EDIT" in prompt
    if not edit and "MARSHAL_FAKE_API_READ" not in prompt:
        raise ValueError("Choose MARSHAL_FAKE_API_READ or MARSHAL_FAKE_API_EDIT")
    if step == 0:
        return tool("Read", file_path=FIXTURE)
    if step == 1 and ORIGINAL in output(0):
        if edit:
            return tool("Edit", file_path=FIXTURE, old_string=ORIGINAL, new_string=EDITED)
        return {"type": "text", "text": ORIGINAL}
    if edit and step == 2:
        output(1)
        return tool("Bash", command=COMMIT_COMMAND, description="Commit the fixture edit")
    if edit and step == 3:
        output(2)
        return {"type": "text", "text": "Committed marshal-fake-api.txt."}
    raise ValueError("Unexpected fixture contents or script step")


def message(request, probe):
    model = request["model"]
    if not isinstance(model, str) or not re.fullmatch(r"claude-[a-z0-9][a-z0-9._-]{0,120}", model):
        raise ValueError("Invalid model")
    block = script(request, probe)
    reason = "tool_use" if block["type"] == "tool_use" else "end_turn"
    return {"id": "msg_" + secrets.token_hex(12), "type": "message", "role": "assistant",
            "model": model, "content": [block], "stop_reason": reason, "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}}


def stream(message):
    block, = message["content"]
    if block["type"] == "text":
        start = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": block["text"]}
    else:
        start = {**block, "input": {}}
        delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
    events = [
        ("message_start", {"message": {**message, "content": [], "stop_reason": None}}),
        ("content_block_start", {"index": 0, "content_block": start}),
        ("content_block_delta", {"index": 0, "delta": delta}),
        ("content_block_stop", {"index": 0}),
        ("message_delta", {"delta": {"stop_reason": message["stop_reason"], "stop_sequence": None},
                           "usage": {"output_tokens": 1}}),
        ("message_stop", {}),
    ]
    return "".join(f"event: {event}\ndata: {json.dumps({'type': event, **data})}\n\n"
                   for event, data in events).encode()


async def request_response(reader, probe):
    headers = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")
    method, path, version = headers[0].decode("ascii").split()
    fields = dict(tuple(field.strip() for field in line.decode("ascii").split(":", 1))
                  for line in headers[1:] if line)
    fields = {key.lower(): value for key, value in fields.items()}
    path = path.partition("?")[0]
    if method != "POST" or path not in ("/v1/messages", "/v1/messages/count_tokens"):
        return "404 Not Found", "application/json", b'{"type":"error","error":{"type":"not_found_error"}}'
    if fields.get("x-api-key") != PLACEHOLDER:
        return "401 Unauthorized", "application/json", b'{"type":"error","error":{"type":"authentication_error"}}'
    size = int(fields.get("content-length", "0"))
    if not 0 < size <= MAX_BODY or "transfer-encoding" in fields:
        raise ValueError("Invalid request length")
    request = json.loads(await reader.readexactly(size))
    if path.endswith("/count_tokens"):
        return "200 OK", "application/json", b'{"input_tokens":1}'
    response = message(request, probe)
    if request.get("stream"):
        return "200 OK", "text/event-stream", stream(response)
    return "200 OK", "application/json", json.dumps(response).encode()


async def serve(reader, writer, probe=None):
    try:
        try:
            status, content_type, body = await asyncio.wait_for(request_response(reader, probe), 5)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
            status, content_type = "400 Bad Request", "application/json"
            body = json.dumps({"type": "error", "error": {"type": "invalid_request_error",
                               "message": f"Scripted test API refused request ({type(error).__name__})"}}).encode()
        writer.write(f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {len(body)}"
                     "\r\nConnection: close\r\n\r\n".encode() + body)
        await asyncio.wait_for(writer.drain(), 5)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        # No response is possible after a client abort or an incomplete request.
        pass
    finally:
        writer.close()
