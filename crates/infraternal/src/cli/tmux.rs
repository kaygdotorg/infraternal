//! `infraternal tmux …`: the tmux-compatible subset for AI tools (D288 Q3, D311, D314, D493).
//!
//! AI tools have seen a great deal of tmux, so they reach for its commands. This module reads the
//! six commands in the subset and runs each as the `sessions` or `windows` verb it means:
//!
//! | tmux            | runs                                                  |
//! |-----------------|-------------------------------------------------------|
//! | `new-session`   | `sessions new local --name <-s> [-- sh -c '<cmd>']`   |
//! | `send-keys`     | `sessions send local:<-t> '<keys>'`                   |
//! | `capture-pane`  | `sessions read local:<-t> --last <-S>`                |
//! | `list-sessions` | `sessions`                                            |
//! | `kill-session`  | `sessions close local:<-t>`                           |
//! | `split-window`  | `sessions new` + `windows open --beside/--below`      |
//!
//! Anything else is refused with "not supported" and exit 2, and nothing ever attaches: the app
//! is where a person uses a session (D311). Successful commands print what tmux would (usually
//! nothing); `--json` prints the usual envelope.
use super::sessions::{output, request};
use clap::ArgMatches;
use infraternal_agent::automation::Reply;
use serde_json::{Value, json};
use std::{fmt::Write as _, process::ExitCode};

/// The commands of the subset, as `infraternal tmux --help` lists them.
const SUPPORTED: &str =
    "new-session, send-keys, capture-pane, list-sessions, kill-session, split-window";

/// Lines `capture-pane` returns when no `-S` is given: about one screen.
const DEFAULT_CAPTURE: u64 = 50;

/// Read the tmux words and run the matching verb.
pub fn run(matches: &ArgMatches, json_output: bool) -> ExitCode {
    let words: Vec<String> = matches
        .get_many::<String>("args")
        .map_or_else(Vec::new, |args| args.cloned().collect());
    let state = matches.get_one::<String>("state");
    let command = format!("tmux {}", words.first().map_or("", String::as_str));
    let reply = match translate(&words) {
        Ok(steps) => perform(state, steps),
        Err(reply) => reply,
    };
    if json_output || reply.code != 0 {
        return output(&command, reply, json_output);
    }
    // Print what tmux prints: the captured text, the session list, or nothing.
    if let Some(text) = reply.data["tmux_output"].as_str() {
        print!("{text}");
    }
    ExitCode::SUCCESS
}

/// One verb to run, in order.
#[derive(Debug, PartialEq)]
enum Step {
    /// A `sessions`/`windows` action and its input.
    Call(&'static str, Value),
    /// Print the captured text of the previous read.
    PrintText,
    /// Print the previous list in tmux's `name: …` shape.
    PrintList,
}

/// A usage refusal that names the fix.
fn usage(message: impl Into<String>, next: &str) -> Reply {
    Reply {
        code: 2,
        message: message.into(),
        next: next.into(),
        data: json!({}),
    }
}

/// tmux targets name a session, optionally with `:window.pane`; only the session matters here.
fn target(text: &str) -> String {
    let session = text.split_once(':').map_or(text, |(session, _)| session);
    format!("local:{session}")
}

/// A fresh session name for commands that create one without `-s`.
fn fresh_name() -> String {
    format!("tmux-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
}

/// Flags found in tmux words: each letter with its value, for flags that take one.
type Flags<'a> = Vec<(char, Option<&'a str>)>;

/// Splits `args` into flags (with their values, for flags in `valued`) and the rest.
/// Returns an error naming the first flag tmux has but this subset does not.
fn flags<'a>(
    args: &'a [String],
    switches: &str,
    valued: &str,
) -> Result<(Flags<'a>, Vec<&'a str>), Reply> {
    let mut found = Vec::new();
    let mut rest = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            rest.extend(args[index + 1..].iter().map(String::as_str));
            break;
        }
        if !rest.is_empty() || !arg.starts_with('-') || arg.len() < 2 {
            rest.push(arg);
            index += 1;
            continue;
        }
        let mut letters = arg[1..].chars();
        while let Some(letter) = letters.next() {
            if switches.contains(letter) {
                found.push((letter, None));
            } else if valued.contains(letter) {
                let attached = letters.as_str();
                let value = if attached.is_empty() {
                    index += 1;
                    args.get(index).map(String::as_str).ok_or_else(|| {
                        usage(
                            format!("-{letter} needs a value."),
                            "Give the value after the flag.",
                        )
                    })?
                } else {
                    attached
                };
                found.push((letter, Some(value)));
                break;
            } else {
                return Err(usage(
                    format!("The tmux option -{letter} is not supported here."),
                    "Drop that option; infraternal tmux keeps a small subset.",
                ));
            }
        }
        index += 1;
    }
    Ok((found, rest))
}

/// The value of flag `letter`, if given.
fn flag<'a>(found: &[(char, Option<&'a str>)], letter: char) -> Option<&'a str> {
    found
        .iter()
        .rev()
        .find(|(l, _)| *l == letter)
        .and_then(|(_, v)| *v)
}

/// A shell command given as words, run the way tmux runs it: through `sh -c`.
fn shell(words: &[&str]) -> Option<Value> {
    (!words.is_empty()).then(|| json!(["/bin/sh", "-c", words.join(" ")]))
}

/// Turn tmux words into the verbs to run.
fn translate(words: &[String]) -> Result<Vec<Step>, Reply> {
    let Some((name, args)) = words.split_first() else {
        return Err(usage(
            "Say which tmux command to run.",
            &format!("infraternal tmux keeps this subset: {SUPPORTED}."),
        ));
    };
    match name.as_str() {
        "new-session" | "new" => {
            let (found, rest) = flags(args, "dP", "s")?;
            let mut input = json!({"host": "local", "name": flag(&found, 's').map_or_else(fresh_name, str::to_owned)});
            if let Some(command) = shell(&rest) {
                input["command"] = command;
            }
            Ok(vec![Step::Call("sessions.new", input)])
        }
        "send-keys" | "send" => {
            let (found, rest) = flags(args, "l", "t")?;
            let session = flag(&found, 't').ok_or_else(|| {
                usage(
                    "send-keys needs -t <session>.",
                    "Name the session, as in send-keys -t build 'make' Enter.",
                )
            })?;
            let literal = found.iter().any(|(letter, _)| *letter == 'l');
            let text: String = rest
                .iter()
                .map(|word| {
                    if literal {
                        (*word).to_owned()
                    } else {
                        key(word)
                    }
                })
                .collect();
            Ok(vec![Step::Call(
                "sessions.send",
                json!({"target": target(session), "text": text}),
            )])
        }
        "capture-pane" | "capturep" => {
            // -p prints, -J joins wrapped lines: both are how a read already behaves.
            let (found, rest) = flags(args, "pJe", "tSE")?;
            if !rest.is_empty() {
                return Err(usage(
                    "capture-pane takes no other words.",
                    "Use capture-pane -p -t <session>.",
                ));
            }
            let session = flag(&found, 't').ok_or_else(|| {
                usage(
                    "capture-pane needs -t <session> here.",
                    "Name the session, as in capture-pane -p -t build.",
                )
            })?;
            let last = flag(&found, 'S')
                .and_then(|start| start.parse::<i64>().ok())
                .map_or(DEFAULT_CAPTURE, |start| {
                    start.unsigned_abs().clamp(1, 10_000)
                });
            Ok(vec![
                Step::Call(
                    "sessions.read",
                    json!({"target": target(session), "last": last}),
                ),
                Step::PrintText,
            ])
        }
        "list-sessions" | "ls" => {
            let (_, rest) = flags(args, "", "")?;
            if !rest.is_empty() {
                return Err(usage(
                    "list-sessions takes no other words.",
                    "Use list-sessions alone.",
                ));
            }
            Ok(vec![
                Step::Call("sessions.list", json!({})),
                Step::PrintList,
            ])
        }
        "kill-session" => {
            let (found, _) = flags(args, "", "t")?;
            let session = flag(&found, 't').ok_or_else(|| {
                usage(
                    "kill-session needs -t <session>.",
                    "Name the session, as in kill-session -t build.",
                )
            })?;
            Ok(vec![Step::Call(
                "sessions.close",
                json!({"target": target(session)}),
            )])
        }
        "split-window" | "splitw" => {
            // -d keeps the keyboard where it is; a new window never takes it anyway (D493).
            let (found, rest) = flags(args, "hvdP", "t")?;
            let side = if found.iter().any(|(letter, _)| *letter == 'h') {
                "beside"
            } else {
                "below"
            };
            let anchor = flag(&found, 't').map_or_else(String::new, target);
            let name = fresh_name();
            let mut new = json!({"host": "local", "name": name});
            if let Some(command) = shell(&rest) {
                new["command"] = command;
            }
            Ok(vec![
                Step::Call("sessions.new", new),
                Step::Call(
                    "windows.open",
                    json!({"target": format!("local:{name}"), side: anchor}),
                ),
            ])
        }
        "attach-session" | "attach" | "a" | "switch-client" | "switchc" => Err(usage(
            "infraternal never attaches a terminal; the app is where you use sessions.",
            "Open the session in the app, or put it on your screen with infraternal windows open local:<session>.",
        )),
        other => Err(usage(
            format!("The tmux command \"{other}\" is not supported."),
            &format!("infraternal tmux keeps this subset: {SUPPORTED}."),
        )),
    }
}

/// The bytes a tmux key name sends; any other word is sent as typed.
fn key(word: &str) -> String {
    let named = match word {
        "Enter" | "C-m" | "KPEnter" => "\r",
        "Tab" | "C-i" => "\t",
        "Escape" | "C-[" => "\x1b",
        "Space" => " ",
        "BSpace" => "\x7f",
        "Up" => "\x1b[A",
        "Down" => "\x1b[B",
        "Right" => "\x1b[C",
        "Left" => "\x1b[D",
        "Home" => "\x1b[H",
        "End" => "\x1b[F",
        "DC" => "\x1b[3~",
        "PgUp" | "PPage" => "\x1b[5~",
        "PgDn" | "NPage" => "\x1b[6~",
        _ => {
            // C-a … C-z are the control characters 1 … 26.
            if let Some(letter) = word.strip_prefix("C-").filter(|rest| rest.len() == 1)
                && let Some(letter) = letter.chars().next().filter(char::is_ascii_alphabetic)
            {
                return char::from(letter.to_ascii_lowercase() as u8 - b'a' + 1).to_string();
            }
            return word.to_owned();
        }
    };
    named.to_owned()
}

/// Run the steps in order, stopping at the first refusal.
fn perform(state: Option<&String>, steps: Vec<Step>) -> Reply {
    let mut last = Reply {
        code: 0,
        message: String::new(),
        next: String::new(),
        data: json!({}),
    };
    for step in steps {
        match step {
            Step::Call(action, input) => {
                if let Err(reply) = infraternal_agent::automation::validate_action(action, &input) {
                    return reply;
                }
                last = request(state, action, &input);
                if last.code != 0 {
                    return last;
                }
            }
            Step::PrintText => {
                let text = last.data["text"].as_str().unwrap_or_default().to_owned();
                last.data["tmux_output"] = json!(text);
            }
            Step::PrintList => {
                let mut lines = String::new();
                for row in last.data["sessions"].as_array().into_iter().flatten() {
                    let name = row["name"].as_str().unwrap_or("");
                    let id = row["id"].as_str().unwrap_or("");
                    let _ = writeln!(lines, "{name}: {id}");
                }
                last.data["tmux_output"] = json!(lines);
            }
        }
    }
    last
}

#[cfg(test)]
mod tests {
    //! Each tmux command in the subset becomes the verb it means; others are refused.
    use super::*;

    /// Splits a test command line into tmux words.
    fn words(text: &str) -> Vec<String> {
        text.split(' ').map(str::to_owned).collect()
    }

    /// Each command of the subset becomes the `sessions` or `windows` verb it means.
    #[test]
    fn the_subset_maps_onto_session_and_window_verbs() {
        assert_eq!(
            translate(&words("send-keys -t build:0.1 make Enter")).unwrap(),
            vec![Step::Call(
                "sessions.send",
                json!({"target": "local:build", "text": "make\r"})
            )]
        );
        assert_eq!(
            translate(&words("send-keys -l -t build Enter")).unwrap(),
            vec![Step::Call(
                "sessions.send",
                json!({"target": "local:build", "text": "Enter"})
            )]
        );
        assert_eq!(
            translate(&words("capture-pane -p -t build -S -200")).unwrap(),
            vec![
                Step::Call(
                    "sessions.read",
                    json!({"target": "local:build", "last": 200})
                ),
                Step::PrintText
            ]
        );
        assert_eq!(
            translate(&words("kill-session -t build")).unwrap(),
            vec![Step::Call(
                "sessions.close",
                json!({"target": "local:build"})
            )]
        );
        let new = translate(&words("new-session -d -s build make test")).unwrap();
        assert_eq!(
            new,
            vec![Step::Call(
                "sessions.new",
                json!({"host": "local", "name": "build", "command": ["/bin/sh", "-c", "make test"]})
            )]
        );
        let split = translate(&words("split-window -h -t build top")).unwrap();
        let Step::Call("windows.open", open) = &split[1] else {
            panic!("{split:?}")
        };
        assert_eq!(open["beside"], "local:build");
        let below = translate(&words("splitw")).unwrap();
        let Step::Call("windows.open", open) = &below[1] else {
            panic!("{below:?}")
        };
        assert_eq!(open["below"], "", "no -t: below the window this runs in");
    }

    /// Other commands, other flags and every attach are usage errors with a next step.
    #[test]
    fn everything_else_is_not_supported_and_nothing_attaches() {
        for line in [
            "attach -t build",
            "has-session -t build",
            "new-session -c /tmp",
            "kill-server",
            "",
        ] {
            let refused = translate(&if line.is_empty() {
                Vec::new()
            } else {
                words(line)
            })
            .unwrap_err();
            assert_eq!(refused.code, 2, "{line}");
            assert!(!refused.next.is_empty(), "{line}");
        }
    }

    /// `C-c` and friends send their control character; other words are sent as typed.
    #[test]
    fn control_keys_become_control_characters() {
        assert_eq!(key("C-c"), "\x03");
        assert_eq!(key("C-d"), "\x04");
        assert_eq!(key("hello"), "hello");
    }
}
