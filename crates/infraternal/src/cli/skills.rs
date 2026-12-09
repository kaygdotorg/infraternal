//! Renders and writes command skills from the registered action contracts.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};

use infraternal_plugin_api::{ActionDefinition, ActionRegistry, JsonSchema, JsonSchemaType};
use serde::Serialize;

/// A visible command and its concise description for `infraternal skill`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SkillCommand {
    /// Command path without the executable name.
    pub command: String,
    /// Concise description shared with CLI help.
    pub description: String,
}

/// Return every visible action in the registration order used by CLI help.
#[must_use]
pub fn commands(registry: &ActionRegistry) -> Vec<SkillCommand> {
    registry
        .actions()
        .filter(|registered| registered.action.is_public())
        .map(|registered| SkillCommand {
            command: registered.action.command.join(" "),
            description: registered.action.description.clone(),
        })
        .collect()
}

/// Render one complete Markdown skill from the action's canonical metadata.
///
/// # Errors
///
/// Returns an error if the action metadata cannot be serialized as JSON.
pub fn render_action(action: &ActionDefinition) -> Result<String, serde_json::Error> {
    let name = format!("infraternal-{}", file_stem(&action.command));
    let mut output = format!(
        "---\nname: {name}\ndescription: {}\n---\n\n# `infraternal {}`\n\n## When to use\n\n{}\n\n## Steps\n",
        serde_json::to_string(&action.description)?,
        action.command.join(" "),
        action.when_to_use
    );
    for (index, instruction) in action.instructions.iter().enumerate() {
        let _ = write!(output, "\n{}. {instruction}", index + 1);
    }

    output.push_str("\n\n## Inputs\n");
    render_inputs(&mut output, action);

    output.push_str("\n\n## Outputs and JSON shape\n\n```json\n");
    output.push_str(&serde_json::to_string_pretty(&action.output_schema)?);
    output.push_str("\n```\n");

    if let Some(hosted) = &action.hosted {
        server_action(&mut output, hosted);
    }

    output.push_str("\n## Examples\n");
    if action.examples.is_empty() {
        output.push_str("\nNo examples are registered.\n");
    } else {
        for example in &action.examples {
            let _ = write!(
                output,
                "\n- `infraternal {}` — {}",
                example.invocation, example.description
            );
        }
        output.push('\n');
    }

    output.push_str("\n## Safety\n");
    if !action.safety.destructive && !action.safety.dry_run_first && action.safety.notes.is_empty()
    {
        output.push_str("\nNo destructive operation is declared.\n");
    } else {
        if action.safety.destructive {
            output.push_str("\n- This command can remove data, access, or running services.");
        }
        if action.safety.dry_run_first {
            output.push_str("\n- Review a dry run before applying the change.");
        }
        for note in &action.safety.notes {
            let _ = write!(output, "\n- {note}");
        }
        output.push('\n');
    }
    Ok(output)
}

/// Write one Markdown file per visible action and return the file names.
///
/// Temporary files are created next to their destination so each replacement
/// is atomic on the destination filesystem. Duplicate sanitized names fail
/// before any output file is written.
///
/// # Errors
///
/// Returns an error when the directory cannot be created, an action schema
/// cannot be serialized, filenames collide, or a file cannot be replaced.
pub fn write_all(registry: &ActionRegistry, directory: &Path) -> io::Result<Vec<String>> {
    let skills = registry
        .actions()
        .filter(|registered| registered.action.is_public())
        .map(|registered| {
            let file_name = format!("infraternal-{}.md", file_stem(&registered.action.command));
            (file_name, registered.action)
        })
        .collect::<Vec<_>>();
    let mut unique_names = BTreeSet::new();
    if skills
        .iter()
        .any(|(file_name, _)| !unique_names.insert(file_name.clone()))
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "registered commands produce duplicate skill filenames",
        ));
    }

    fs::create_dir_all(directory)?;
    let mut written = Vec::with_capacity(skills.len());
    for (index, (file_name, action)) in skills.into_iter().enumerate() {
        let markdown = render_action(action).map_err(io::Error::other)?;
        let destination = directory.join(&file_name);
        write_atomic(&destination, markdown.as_bytes(), index)?;
        written.push(file_name);
    }
    Ok(written)
}

fn file_stem(command: &[String]) -> String {
    command
        .join("-")
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_owned()
}

/// Print operands and flags with the spelling used by the generated CLI.
fn render_inputs(output: &mut String, action: &ActionDefinition) {
    let schema = &action.input_schema;
    let positional = action
        .cli_positionals
        .iter()
        .filter_map(|name| schema.properties.get_key_value(name));
    let named = schema
        .properties
        .iter()
        .filter(|(name, _)| !action.cli_positionals.contains(name));
    let mut visible = positional
        .chain(named)
        .filter(|(name, _)| !action.cli_hidden_inputs.contains(name))
        .peekable();
    if visible.peek().is_none() {
        output.push_str("\nNo inputs.\n");
        return;
    }
    for (name, property) in visible {
        let required = schema.required.iter().any(|field| field == name);
        let (spelling, position) = if action.cli_positionals.contains(name) {
            (name.clone(), "positional")
        } else {
            (format!("--{}", name.replace('_', "-")), "option")
        };
        let description = property.description.as_deref().unwrap_or("No description.");
        let value_type = schema_type(property);
        let _ = write!(
            output,
            "\n- `{spelling}` ({position}, {value_type}, {}): {description}",
            if required { "required" } else { "optional" }
        );
    }
    output.push('\n');
}

/// Give readers a short label for a value or an array's item type.
fn schema_type(schema: &JsonSchema) -> String {
    match schema.schema_type {
        JsonSchemaType::Any => "JSON value".to_owned(),
        JsonSchemaType::Array => schema.items.as_deref().map_or_else(
            || "array".to_owned(),
            |item| format!("array of {}", schema_type(item)),
        ),
        JsonSchemaType::String => "string".to_owned(),
        JsonSchemaType::Integer => "integer".to_owned(),
        JsonSchemaType::Number => "number".to_owned(),
        JsonSchemaType::Boolean => "boolean".to_owned(),
        JsonSchemaType::Object => "object".to_owned(),
    }
}

/// Describe the server action behind a command in plain words: who may run it, what it
/// changes, which API key scope it needs and whether it asks for a passkey (#794).
///
/// This used to be the action's raw definition as JSON, with Rust names such as
/// `{"One": "mesh.node"}`, `"target": "Node"` and schema type names an AI tool cannot use.
/// The API's own steps are kept at the end, because they differ from the terminal steps.
///
/// The input and output schema names stay in the list: they are the contract type names the
/// API publishes, so an AI tool that calls the action over the API knows which request body to
/// build and which response to expect. They were part of the raw JSON this list replaced.
fn server_action(output: &mut String, hosted: &infraternal_plugin_api::ActionDef) {
    use infraternal_plugin_api::{DryRun, Effect, Permission, Target};

    let permission = match hosted.permission {
        Permission::One(permission) => format!("`{permission}`"),
        Permission::Any(permissions) => permissions
            .iter()
            .map(|permission| format!("`{permission}`"))
            .collect::<Vec<_>>()
            .join(" or "),
    };
    let effect = match hosted.effect {
        Effect::Read => "reads only",
        Effect::Write => "changes state",
        Effect::Destructive => "can remove data or access",
    };
    let target = match hosted.target {
        Target::Global => "the server",
        Target::Node => "one node",
        Target::Host => "one host",
        Target::Session => "one terminal session",
    };
    let scope = hosted.api_scope.map_or_else(
        || "none: an API key cannot run it".to_owned(),
        |scope| format!("`{scope}`"),
    );
    let passkey = if hosted.fresh_passkey {
        "asked for each time"
    } else {
        "not needed"
    };
    let dry_run = match hosted.dry_run {
        DryRun::Unsupported => "not available",
        DryRun::Supported => "available",
        DryRun::Required => "required before the change",
    };
    let _ = write!(
        output,
        "\n## Server action\n\n- Action: `{}`\n- Input schema: `{}`\n- Output schema: `{}`\n- Permission: {permission}\n- Effect: {effect}, on {target}\n- API key scope: {scope}\n- Passkey: {passkey}\n- Dry run: {dry_run}\n",
        hosted.id, hosted.input.0, hosted.output.0
    );
    if !hosted.instructions.is_empty() {
        output.push_str("\nSteps for API callers:\n");
        for (index, step) in hosted.instructions.iter().enumerate() {
            let _ = write!(output, "\n{}. {step}", index + 1);
        }
        output.push('\n');
    }
}

fn write_atomic(destination: &Path, bytes: &[u8], index: usize) -> io::Result<()> {
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("skill.md");
    let temporary =
        destination.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), index));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    if let Err(error) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    drop(file);
    if let Err(error) = fs::rename(&temporary, destination) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Confirms generated skills reflect visible action metadata and write safely.

    use std::{fs, path::PathBuf};

    #[cfg(feature = "plugin-server")]
    use super::render_action;
    use super::{commands, write_all};
    use crate::cli::actions::registry;

    /// The skill must present the operands in the same order as command parsing.
    #[test]
    fn generated_skills_keep_positional_order() {
        let registry = registry().expect("registered action metadata");
        for registered in registry.actions().filter(|a| a.action.is_public()) {
            let action = registered.action;
            let skill = super::render_action(action).expect("render generated skill");
            let mut remaining = skill.split("## Inputs\n").nth(1).expect("inputs section");
            for operand in &action.cli_positionals {
                if !action.cli_hidden_inputs.contains(operand) {
                    remaining = remaining
                        .split_once(&format!("- `{operand}` (positional"))
                        .unwrap_or_else(|| {
                            panic!(
                                "{:?}: missing or out-of-order operand {operand}",
                                action.command
                            )
                        })
                        .1;
                }
            }
        }
    }

    /// Server actions read as plain words an AI tool can use, not Rust enum names (#794).
    #[test]
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    fn server_action_section_is_plain_words() {
        let registry = registry().expect("registered action metadata");
        let hosts = registry
            .find(&["hosts", "list"])
            .expect("hosts list")
            .action;
        let skill = super::render_action(hosts).expect("render hosts list skill");
        assert!(skill.contains("## Server action"), "{skill}");
        assert!(skill.contains("- Action: `remote.host.list`"), "{skill}");
        assert!(skill.contains("- API key scope: `hosts:read`"), "{skill}");
        let hosted = hosts.hosted.expect("hosts list is a server action");
        assert!(
            skill.contains(&format!("- Input schema: `{}`", hosted.input.0)),
            "{skill}"
        );
        assert!(
            skill.contains(&format!("- Output schema: `{}`", hosted.output.0)),
            "{skill}"
        );
        assert!(
            skill.contains("- Effect: reads only, on the server"),
            "{skill}"
        );
        for raw in [
            "\"One\"",
            "\"target\": \"",
            "\"fresh_passkey\"",
            "\"opens\"",
        ] {
            assert!(!skill.contains(raw), "{raw}: {skill}");
        }
        // The list's own fields are described for the reader.
        assert!(skill.contains("\"last_seen\""), "{skill}");
        assert!(
            !skill.contains("perform the registered action"),
            "boilerplate when-to-use: {skill}"
        );
    }

    /// Session operands must match the CLI and must not appear as flags.
    #[test]
    #[cfg(all(feature = "plugin-agent", target_os = "linux"))]
    fn session_skill_uses_registered_operands_and_flags() {
        let registry = registry().expect("registered action metadata");
        let new = registry.find(&["sessions", "new"]).expect("new action");
        let skill = super::render_action(new.action).expect("render new session skill");
        assert!(skill.contains("`host` (positional, string, required)"));
        assert!(skill.contains("`--name` (option, string, required)"));
        let send = registry.find(&["sessions", "send"]).expect("send action");
        let skill = super::render_action(send.action).expect("render send session skill");
        assert!(skill.contains("`target` (positional, string, required)"));
        assert!(skill.contains("`text` (positional, string, required)"));
    }

    #[test]
    #[cfg(feature = "plugin-server")]
    fn generated_skill_contains_front_matter_inputs_outputs_and_safety() {
        let registry = registry().expect("registered action metadata");
        let action = registry
            .find(&["server", "init"])
            .expect("server init action")
            .action;
        let skill = render_action(action).expect("render server init skill");
        assert!(skill.starts_with("---\nname: infraternal-server-init\n"));
        assert!(skill.contains("## When to use"));
        assert!(skill.contains("## Steps"));
        assert!(skill.contains("Review a dry run before applying the change."));
        assert!(skill.contains("--dry-run"));
        assert!(skill.contains("schema_version"));
    }

    #[test]
    fn writing_skills_creates_one_file_per_visible_action() {
        let registry = registry().expect("registered action metadata");
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(std::env::temp_dir, PathBuf::from)
            .join(format!("skill-generation-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&target);
        let files = write_all(&registry, &target).expect("write generated skills");
        let visible = commands(&registry);
        assert_eq!(files.len(), visible.len());
        assert!(files.contains(&"infraternal-status.md".to_owned()));
        #[cfg(feature = "plugin-agent")]
        assert!(!files.contains(&"infraternal-agent.md".to_owned()));
        #[cfg(feature = "plugin-agent")]
        {
            // Placeholders are not written (D299 C5); a working agent command is.
            assert!(!files.contains(&"infraternal-agent-up.md".to_owned()));
        }
        #[cfg(all(feature = "remote", target_os = "linux"))]
        assert!(files.contains(&"infraternal-up.md".to_owned()));
        #[cfg(not(all(feature = "remote", target_os = "linux")))]
        assert!(!files.contains(&"infraternal-up.md".to_owned()));
        #[cfg(feature = "remote")]
        assert!(files.contains(&"infraternal-agent-join.md".to_owned()));
        for file in files {
            assert!(fs::read_to_string(target.join(file)).is_ok());
        }
        fs::remove_dir_all(target).expect("remove generated skill files");
    }
}
