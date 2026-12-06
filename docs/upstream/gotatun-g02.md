<!-- G02 notes for the owner: the buffered TUN reader stops for good after one bad frame (#260, J1860). -->
# G02: one bad frame stops the buffered TUN reader

**Status (2026-12-05, J1860): branch ready, nothing posted.** The owner decided on 2026-12-05 to
report this as a public bug, under the owner's name. These notes are facts for the owner to write the
report and PR from; they are not the text to post.

## Branch

- GitHub: <https://github.com/kaygdotorg/gotatun/tree/j1860-g02-bad-frame>, commit
  `2b11019f216548c5c2f253a766e744160186688d`. Forgejo has the same branch.
- One commit on upstream `main` `7e93838`: `gotatun/src/tun/buffer.rs` and a `CHANGELOG.md`
  entry under *Unreleased → Fixed*. +104 / −9 lines, tests included.
- Author kayg. The commit ends with a `Co-Authored-By: Claude …` trailer. Upstream's
  `CONTRIBUTING.md` asks for a person behind every submission; the owner decides whether to keep the
  trailer (§8 question 1 in [gotatun.md](gotatun.md)).

## The bug, on upstream `main` `7e93838`

- `is_fatal_tun_error` in `gotatun/src/tun/buffer.rs` treats `io::ErrorKind::InvalidData` and
  `InvalidInput` as "the TUN device was deleted".
- Those kinds come from one frame: a packet the reader cannot decode, or a packet the device refuses.
- `BufferedIpRecv` then leaves its read loop for good. Outgoing traffic stops until the device is
  created again. `BufferedIpSend` uses the same check for a refused packet.
- Trigger: any process that can write a raw IP packet into the TUN, for example an IPv6 packet with
  a wrong extension header length from a process with `CAP_NET_RAW` (found in #260, J143 P2-1).
- On macOS a closed utun descriptor (`EBADF`) was not fatal, so the reader never stopped.

## The fix

- Fatal now: `NotFound`, `UnexpectedEof`, `BrokenPipe`; `EBADF` on every Unix; `EBADFD` and
  `ENODEV` on Linux; the Windows EOF case. Everything else is logged and the loop reads the next frame.

## Tests (red, then green)

- `bad_frame_does_not_stop_the_reader`: a scripted `IpRecv` returns `InvalidData`, `InvalidInput`,
  then a valid packet. The valid packet must arrive.
- `closed_descriptor_stops_the_reader`: `EBADF` still stops the reader.
- On unchanged `7e93838` the first test fails (`a bad frame must not stop the reader`, the reader
  returned `UnexpectedEof`, channel closed). With the fix both pass. `cargo fmt --check`,
  `cargo clippy -D warnings` and the workspace tests with all features pass. Logs are attached to #260.

## Not included

- The UDP side (`handle_incoming` stopping on a `recv_many_from` error, and Windows
  `ConnectionReset`). Upstream #226 and the closed #227 cover it (§4.1 of [gotatun.md](gotatun.md)).
