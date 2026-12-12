#!/usr/bin/env python3
"""Fail if a server-readable terminal relay entry becomes reachable again (#893, D422, D491).

Since D422 was amended on 2026-12-11 no server link opens, attaches or relays a terminal:
the browser socket refuses `terminal.open`, `ssh.session.open` and `terminal.startup` and
ends every attach, input and screen stream with 4409 "no private path", and the infraternal
agent closes every terminal stream a server link opens. The relay code behind those refusals
is deleted in slices (S10c). This check is the guard for that work and for what comes after
it: it reads the sources, needs no build, and keeps a relay entry from coming back.

What it checks:

1. In `handle_client_frame` (crates/infraternal-server/src/websocket.rs), the first arm that
   names any of the three open actions is the fixed refusal: it answers
   `NO_PRIVATE_PATH_REFUSAL` and calls nothing else.
2. The first arm that names `Frame::AttachTerm` or any terminal or screen stream frame ends
   the stream with `refuse_private_stream`, covers attach, input, query replies, resize,
   credit and screen frames, and refuses every browser-opened (odd) stream with no exception.
3. The socket keeps no terminal attachment table: no `ClientAttachment` and no
   `attachments.insert(` anywhere in that file. (Until S10c the table existed but stayed
   empty; it is gone now, so bringing it back is a regression.)
4. The agent keeps its compile-time stop (`SERVER_LINK_TERMINALS` is false and asserted).
5. The runtime proofs still exist, so a deletion cannot take them along unnoticed.

Usage: terminal-relay-guard.py [repo root]. Exit 0 with one PASS line, or 1 listing every
failed rule. The functions take source text, so scripts/test-terminal-relay-guard.py can feed
them broken copies.
"""
from pathlib import Path
import re
import sys

WEBSOCKET = Path("crates/infraternal-server/src/websocket.rs")
DAEMON = Path("crates/infraternal-agent/src/daemon.rs")
RUNTIME_PROOFS = {
    Path("crates/infraternal-server/src/auth/socket_tests/no_private_path.rs"): (
        "terminal_opens_and_startup_are_refused_before_any_row_or_agent_call",
        "attach_input_and_screen_openings_end_their_stream_with_4409",
    ),
    Path("crates/infraternal-agent/src/daemon_no_private_path_tests.rs"): (
        "only_an_authenticated_link_claims_browser_peers",
    ),
    Path("crates/infraternal-agent/src/remote_primed_native.rs"): (
        "every_server_terminal_stream_is_closed_4409_at_once",
    ),
}
OPEN_ACTIONS = ('"terminal.open"', '"ssh.session.open"', '"terminal.startup"')
STREAM_FRAMES = ("Frame::Input", "Frame::InputReply", "Frame::Resize", "Frame::Credit", "Frame::Desktop")
ATTACH_GUARD = "stream_id % 2 == 1"
# An arm of the frame match starts at exactly eight spaces of indentation.
ARM_START = re.compile(r"^ {8}(?![ {}|/])\S")


def frame_arms(source):
    """Return (first line, last line, pattern, body) for each arm of `handle_client_frame`'s match.

    Line numbers are 1-based and inclusive.
    """
    lines = source.split("\n")
    start = next((i for i, line in enumerate(lines) if line.startswith("async fn handle_client_frame")), None)
    if start is None:
        raise ValueError("handle_client_frame not found")
    match = next((i for i in range(start, len(lines)) if lines[i].strip() == "match decoded.frame {"), None)
    if match is None:
        raise ValueError("handle_client_frame has no `match decoded.frame`")
    end = next((i for i in range(match + 1, len(lines)) if lines[i] == "    }"), None)
    if end is None:
        raise ValueError("the frame match does not close")
    starts = [i for i in range(match + 1, end) if ARM_START.match(lines[i])]
    arms = []
    for index, first in enumerate(starts):
        last = starts[index + 1] if index + 1 < len(starts) else end
        text = "\n".join(lines[first:last])
        pattern, _, body = text.partition("=>")
        arms.append((first + 1, last, pattern, body))
    return arms


def check_websocket(source):
    """Rules 1 to 3 over the browser socket source; returns the failures."""
    failures = []
    arms = frame_arms(source)
    opens = [arm for arm in arms if any(action in arm[2] for action in OPEN_ACTIONS)]
    if not opens:
        failures.append("no arm refuses the terminal open actions")
    else:
        line, _, pattern, body = opens[0]
        if not all(action in pattern for action in OPEN_ACTIONS) or "NO_PRIVATE_PATH_REFUSAL" not in body:
            failures.append(f"websocket.rs:{line}: the first arm for a terminal open is not the no_private_path refusal")
        elif re.search(r"\.call\(|insert\(|agent|query|sqlx", body):
            failures.append(f"websocket.rs:{line}: the terminal open refusal does more than refuse")
    stream_names = ("Frame::AttachTerm",) + STREAM_FRAMES
    streams = [arm for arm in arms if any(re.search(re.escape(name) + r"\b", arm[2]) for name in stream_names)]
    if not streams:
        failures.append("no arm ends an attach with 4409")
    else:
        refusal_line, _, pattern, body = streams[0]
        if "Frame::AttachTerm" not in pattern:
            failures.append(f"websocket.rs:{refusal_line}: a terminal or screen frame is handled before the 4409 arm")
        if "refuse_private_stream(" not in body:
            failures.append(f"websocket.rs:{refusal_line}: the first attach arm does not end the stream with 4409")
        # Whole names: `Frame::Input` must not be satisfied by `Frame::InputReply`.
        missing = [frame for frame in STREAM_FRAMES if not re.search(re.escape(frame) + r"\b", pattern)]
        if missing:
            failures.append(f"websocket.rs:{refusal_line}: the 4409 arm no longer covers {', '.join(missing)}")
        guard = " ".join(pattern.partition(" if ")[2].split())
        if guard != ATTACH_GUARD:
            failures.append(f"websocket.rs:{refusal_line}: the 4409 arm's guard changed to `{guard}`")
    for number, text in enumerate(source.split("\n"), start=1):
        if "attachments.insert(" in text or "ClientAttachment" in text:
            failures.append(f"websocket.rs:{number}: the socket keeps a terminal attachment table again")
    return failures


def check_agent(source):
    """Rule 4 over the agent's channel loop; returns the failures."""
    failures = []
    if "const SERVER_LINK_TERMINALS: bool = false;" not in source:
        failures.append("daemon.rs: SERVER_LINK_TERMINALS is no longer false")
    if "const _: () = assert!(!SERVER_LINK_TERMINALS);" not in source:
        failures.append("daemon.rs: the compile-time stop on SERVER_LINK_TERMINALS is gone")
    return failures


def check_proofs(root):
    """Rule 5: the runtime tests that prove the refusals still exist."""
    failures = []
    for path, names in RUNTIME_PROOFS.items():
        text = (root / path).read_text() if (root / path).is_file() else ""
        failures.extend(f"{path}: runtime proof {name} is gone" for name in names if f"fn {name}(" not in text)
    return failures


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    try:
        failures = check_websocket((root / WEBSOCKET).read_text())
        failures += check_agent((root / DAEMON).read_text())
        failures += check_proofs(root)
    except (OSError, ValueError) as error:
        failures = [str(error)]
    if failures:
        for failure in failures:
            print(f"terminal relay guard: FAIL {failure}", file=sys.stderr)
        raise SystemExit(1)
    print("terminal relay guard: PASS (no server terminal open, attach or relay entry is reachable)")


if __name__ == "__main__":
    main()
