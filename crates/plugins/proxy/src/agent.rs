//! Exposes `publish` and `unpublish` while accepting Mesh identity only from applied snapshots [#266, #281].

use crate::{
    cli::{PUBLISH_ACTION, UNPUBLISH_ACTION},
    controller::ProxyController,
    supervisor::ProxyLog,
};
use infraternal_plugin_api::{
    AgentPlugin, ComponentPlugin, Dependency, PluginDescriptor, PluginError, PluginState,
    PluginStatus, RoleDef, SchemaRef, SettingDefault,
    present::{Presented, Tone},
};
use serde_json::{Value, json};
use std::{io, path::Path, sync::Arc};

/// Node actions exposed by the compiled infraternal agent registry.
pub const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    id: "proxy",
    api: infraternal_plugin_api::API_VERSION,
    actions: &[PUBLISH_ACTION, UNPUBLISH_ACTION],
    topics: &[],
    settings: Some(SchemaRef(
        r#"{"type":"object","properties":{"enabled":{"type":"boolean","default":true}},"additionalProperties":false}"#,
    )),
    defaults: &[SettingDefault {
        id: "enabled",
        value: infraternal_plugin_api::DefaultValue::Bool(true),
    }],
    dependencies: &[Dependency::ExistingServer],
    can_enable_components: &[],
    events: &[],
    streams: &[],
    roles: &[RoleDef {
        id: "node",
        requires: &[],
        default_enabled: true,
    }],
    max_frame_len: infraternal_plugin_api::MAX_ACTION_BYTES,
    unavailable: br#"{"error":"Proxy publication is unavailable."}"#,
    unavailable_event: br#"{"type":"error","error":"Proxy publication is unavailable."}"#,
};

/// Calls the node-local publication book and its lazy Traefik supervisor.
#[derive(Clone, Default)]
pub struct ProxyAgentPlugin {
    controller: ProxyController,
}

impl ProxyAgentPlugin {
    /// Bind the proxy to the agent state directory and its sanitized log pipeline.
    ///
    /// # Errors
    /// Returns an error when the configured mirror or public DNS profile is malformed.
    pub fn for_agent(state_dir: &Path, log: Arc<ProxyLog>) -> io::Result<Self> {
        Ok(Self {
            controller: ProxyController::for_agent(state_dir, log)?,
        })
    }

    /// Share the controller with the Mesh accepted-configuration observer.
    #[must_use]
    pub fn controller(&self) -> ProxyController {
        self.controller.clone()
    }
}

impl AgentPlugin for ProxyAgentPlugin {
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }

    fn has_cli(&self) -> bool {
        true
    }

    fn present(
        &self,
        action_id: &str,
        output: &[u8],
        _width: usize,
    ) -> Result<Presented, PluginError> {
        let value: Value = serde_json::from_slice(output).map_err(|_| PluginError::Rejected)?;
        match action_id {
            "proxy.publish" => present_publications(value),
            "proxy.unpublish" => present_unpublish(&value),
            _ => Err(PluginError::UnknownAction),
        }
    }

    fn call(&mut self, action_id: &str, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        self.controller.call(action_id, input)
    }
}

impl ComponentPlugin for ProxyAgentPlugin {
    fn descriptor(&self) -> &'static PluginDescriptor {
        &DESCRIPTOR
    }

    fn status(&self) -> PluginStatus {
        PluginStatus {
            state: if self.controller.is_enabled() {
                PluginState::On
            } else {
                PluginState::Off
            },
            active_work: 0,
        }
    }

    fn set_enabled(&self, enabled: bool) -> infraternal_plugin_api::PluginOperation<'_, ()> {
        Box::pin(async move {
            self.controller
                .set_enabled(enabled)
                .map_err(|_| "Proxy publication routes could not be updated.")
        })
    }
}

/// Present `infraternal publish` with no port: the published services, or how to publish one.
fn present_publications(value: Value) -> Result<Presented, PluginError> {
    let services = value
        .get("services")
        .and_then(Value::as_array)
        .ok_or(PluginError::Rejected)?;
    let message = if services.is_empty() {
        "No services are published.".to_owned()
    } else {
        match services.len() {
            1 => "1 published service.".to_owned(),
            count => format!("{count} published services."),
        }
    };
    let body = services
        .iter()
        .map(|service| {
            let url = service
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("Unknown address");
            let access = service
                .get("access")
                .and_then(Value::as_str)
                .unwrap_or("Mesh access unavailable");
            format!("{url} · {access}")
        })
        // How the proxy is contained matters only once something is published (#794).
        .chain(
            value["containment"]["detail"]
                .as_str()
                .filter(|_| !services.is_empty())
                .map(|detail| format!("Containment: {detail}")),
        )
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Presented {
        tone: if services
            .iter()
            .any(|service| service.get("reachable").and_then(Value::as_bool) == Some(false))
        {
            Tone::Attention
        } else {
            Tone::Good
        },
        message,
        body: if body.is_empty() {
            String::new()
        } else {
            format!("{body}\n")
        },
        next: if services.is_empty() {
            vec!["infraternal publish <port>".to_owned()]
        } else {
            Vec::new()
        },
        // An empty body makes the CLI print `data` field by field, so with nothing
        // published the reply's own message and containment would come back as rows
        // (#794). The empty list alone says everything; JSON readers get the headline
        // from the envelope's `message`.
        data: if services.is_empty() {
            json!({"services": []})
        } else {
            value
        },
    })
}

fn present_unpublish(value: &Value) -> Result<Presented, PluginError> {
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .filter(|message| !message.trim().is_empty())
        .ok_or(PluginError::Rejected)?
        .to_owned();
    let data = value.get("data").cloned().unwrap_or_else(|| json!({}));
    Ok(Presented {
        tone: Tone::Good,
        message,
        body: String::new(),
        next: Vec::new(),
        data,
    })
}

#[cfg(test)]
mod tests {
    //! Pins what `infraternal publish` prints for an empty and a non-empty list (#794).
    #![allow(clippy::expect_used)]

    use super::present_publications;
    use serde_json::json;

    /// With nothing published, the answer is the headline and how to publish, not the
    /// proxy's containment details.
    #[test]
    fn an_empty_list_says_how_to_publish_and_hides_containment() {
        let shown = present_publications(json!({
            "services": [],
            "containment": {"kind": "cgroup-rootless", "detail": "each proxy process runs in its own cgroup"}
        }))
        .expect("empty list");
        assert_eq!(shown.message, "No services are published.");
        assert!(shown.body.is_empty(), "{}", shown.body);
        assert_eq!(shown.next, ["infraternal publish <port>"]);
        assert_eq!(shown.data, json!({"services": []}));
    }

    /// A published service is listed with its access, and the containment line follows it.
    #[test]
    fn a_published_service_shows_its_url_and_containment() {
        let shown = present_publications(json!({
            "services": [{"url": "https://port-3000.example.org", "access": "mesh grant", "reachable": true}],
            "containment": {"kind": "cgroup", "detail": "contained"}
        }))
        .expect("one service");
        assert!(
            shown
                .body
                .contains("https://port-3000.example.org · mesh grant")
        );
        assert!(shown.body.contains("Containment: contained"));
        assert_eq!(shown.next, Vec::<String>::new());
    }
}
