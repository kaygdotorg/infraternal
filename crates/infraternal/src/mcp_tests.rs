//! The MCP server against a fake signed-in server: both protocol eras, the tool list built from
//! the registry, tool results and errors, and the bounded line reader.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use std::sync::Mutex;

/// Records every call and answers with `answer`.
struct Fake {
    /// The `(action id, input)` of each call.
    calls: Mutex<Vec<(&'static str, Value)>>,
    /// What every call returns.
    answer: Result<Value, ToolFailure>,
}

impl Fake {
    /// A server whose calls all return `answer`.
    fn answering(answer: Result<Value, ToolFailure>) -> Self {
        Self {
            calls: Mutex::default(),
            answer,
        }
    }
}

impl Server for Fake {
    fn call(
        &self,
        action: ActionDef,
        input: &Value,
    ) -> impl Future<Output = Result<Value, ToolFailure>> {
        self.calls.lock().unwrap().push((action.id, input.clone()));
        std::future::ready(self.answer.clone())
    }
}

/// Send `lines` through the server and return its reply lines.
async fn exchange(server: &Fake, lines: &str) -> Vec<Value> {
    let mut output = Vec::new();
    serve(server, lines.as_bytes(), &mut output).await.unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// The generated contract describes both success and error replies from the protocol server.
#[tokio::test]
async fn mcp_skill_output_matches_json_rpc_replies() {
    let registry = crate::cli::actions::registry().unwrap();
    let schema = &registry.find(&["mcp"]).unwrap().action.output_schema;
    let server = Fake::answering(Ok(json!({})));
    let replies = exchange(
        &server,
        "{\"jsonrpc\":\"2.0\",\"id\":\"tools\",\"method\":\"tools/list\"}\nnot-json\n",
    )
    .await;
    assert_eq!(replies[0]["id"], "tools");
    assert_eq!(replies[1]["id"], Value::Null);
    for reply in replies {
        let object = reply.as_object().unwrap();
        assert!(object.keys().all(|key| schema.properties.contains_key(key)));
        assert!(schema.required.iter().all(|key| object.contains_key(key)));
    }
    let id = serde_json::to_value(&schema.properties["id"]).unwrap();
    assert!(id.get("type").is_none());
}

/// A request line in the `initialize` era.
fn request(id: u8, method: &str, params: &Value) -> String {
    format!(
        "{}\n",
        json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
    )
}

/// A request line in the stateless era.
fn stateless(id: u8, method: &str, mut params: Value) -> String {
    params["_meta"] = json!({META_VERSION: STATELESS_VERSION, META_CAPABILITIES: {}});
    request(id, method, &params)
}

/// `initialize` answers with the asked revision when it is spoken, else the newest; the
/// initialized notification gets no reply.
#[tokio::test]
async fn initialize_negotiates_the_revision() {
    let server = Fake::answering(Ok(json!({})));
    let lines = request(1, "initialize", &json!({"protocolVersion":"2025-06-18"}))
        + "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
        + &request(2, "initialize", &json!({"protocolVersion":"1999-01-01"}))
        + &request(3, "ping", &json!({}));
    let replies = exchange(&server, &lines).await;
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert!(replies[0]["result"]["capabilities"]["tools"].is_object());
    assert_eq!(replies[1]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(replies[2]["result"], json!({}));
}

/// The stateless revision discovers the server and gets its required result fields; another
/// version is refused with the supported list.
#[tokio::test]
async fn the_stateless_revision_is_discovered_and_answered_in_its_shapes() {
    let server = Fake::answering(Ok(json!({"entries":[]})));
    let lines = stateless(1, "server/discover", json!({}))
        + &stateless(2, "tools/list", json!({}))
        + &stateless(3, "tools/call", json!({"name":"release_update_history"}))
        + &request(
            4,
            "tools/list",
            &json!({"_meta":{META_VERSION:"2030-01-01",META_CAPABILITIES:{}}}),
        )
        + &request(5, "server/discover", &json!({}));
    let replies = exchange(&server, &lines).await;
    for reply in &replies[..3] {
        assert_eq!(reply["result"]["resultType"], "complete", "{reply}");
        assert_eq!(reply["result"]["_meta"][META_SERVER]["name"], "infraternal");
    }
    assert_eq!(
        replies[0]["result"]["supportedVersions"],
        json!([STATELESS_VERSION])
    );
    for reply in &replies[..2] {
        assert_eq!(reply["result"]["cacheScope"], "private");
        assert!(reply["result"]["ttlMs"].is_number());
    }
    assert_eq!(replies[3]["error"]["code"], -32022);
    assert_eq!(
        replies[3]["error"]["data"]["supported"],
        json!([STATELESS_VERSION])
    );
    assert_eq!(replies[4]["error"]["code"], -32602);
}

/// The tools are exactly the governed registry entries, each with its object input schema, an
/// accepted name, the read hint, and the destructive hint on the one that discards data.
#[tokio::test]
async fn the_tools_are_the_governed_registry_entries() {
    let server = Fake::answering(Ok(json!({})));
    let replies = exchange(&server, &request(1, "tools/list", &json!({}))).await;
    let tools = replies[0]["result"]["tools"].as_array().unwrap();
    #[cfg(feature = "plugin-mesh")]
    let names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    #[cfg(feature = "plugin-mesh")]
    assert_eq!(
        names,
        [
            "release_update_status",
            "release_update_check",
            "release_update_apply",
            "release_update_rollback",
            "release_update_cancel",
            "release_update_history",
            "release_update_settings",
            "mesh_publish_assignment_list",
            "mesh_publish_assignment_mark",
            "mesh_publish_assignment_unmark",
            "people_invite_request",
            "people_role_request",
            "people_cancel_request",
            "people_remove_request",
            "people_approval_result",
            "remote_host_remove",
            "remote_host_approval_result",
        ]
    );
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(
            name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "{name}"
        );
        assert_eq!(tool["inputSchema"]["type"], "object", "{name}");
        assert_eq!(
            tool["inputSchema"]["additionalProperties"], false,
            "{name}: the schema must come from the registry entry"
        );
    }
    let read = |name: &str| {
        tools.iter().find(|tool| tool["name"] == name).unwrap()["annotations"]["readOnlyHint"]
            .as_bool()
            .unwrap()
    };
    assert!(read("release_update_status"));
    assert!(!read("release_update_apply"));
    // Rollback can discard writes since the backup. Person and host removal drop access.
    for tool in tools {
        assert_eq!(
            tool["annotations"]["destructiveHint"],
            matches!(
                tool["name"].as_str(),
                Some("release_update_rollback" | "people_remove_request" | "remote_host_remove")
            ),
            "{}",
            tool["name"]
        );
    }
}

/// A call sends the action's own id and arguments; a refusal is a tool error the model can read,
/// and an unknown tool or bad arguments are protocol errors that send nothing.
#[tokio::test]
async fn calls_reach_the_action_and_refusals_are_tool_errors() {
    let done = Fake::answering(Ok(json!({"quiet_minutes":9})));
    let lines = request(
        1,
        "tools/call",
        &json!({"name":"release_update_settings","arguments":{"quiet_minutes":9}}),
    ) + &request(2, "tools/call", &json!({"name":"release.update.settings"}))
        + &request(
            3,
            "tools/call",
            &json!({"name":"release_update_settings","arguments":[1]}),
        )
        + &request(4, "tools/call", &json!({"name":"remote_host_uninstall"}))
        + &request(5, "resources/list", &json!({}));
    let replies = exchange(&done, &lines).await;
    assert_eq!(replies[0]["result"]["isError"], false);
    assert_eq!(
        replies[0]["result"]["structuredContent"]["quiet_minutes"],
        9
    );
    assert_eq!(
        replies[0]["result"]["content"][0]["text"],
        r#"{"quiet_minutes":9}"#
    );
    for (reply, code) in replies[1..].iter().zip([-32602, -32602, -32602, -32601]) {
        assert_eq!(reply["error"]["code"], code, "{reply}");
    }
    assert_eq!(
        *done.calls.lock().unwrap(),
        [("release.update.settings", json!({"quiet_minutes":9}))]
    );

    let refused = Fake::answering(Err("The server refused: not permitted.".into()));
    let replies = exchange(
        &refused,
        &request(1, "tools/call", &json!({"name":"release_update_apply"})),
    )
    .await;
    assert_eq!(replies[0]["result"]["isError"], true);
    assert_eq!(
        replies[0]["result"]["content"][0]["text"],
        "The server refused: not permitted."
    );
}

/// Bad JSON is a parse error, an oversized line is refused once and skipped whole, and the next
/// message is still served.
#[tokio::test]
async fn lines_are_bounded_and_a_bad_one_does_not_end_the_server() {
    let server = Fake::answering(Ok(json!({})));
    let oversized = "x".repeat(3 * MAX_MESSAGE);
    let lines = format!("not json\n[1]\n\n{oversized}\n") + &request(9, "ping", &json!({}));
    let replies = exchange(&server, &lines).await;
    let codes: Vec<_> = replies
        .iter()
        .map(|reply| reply["error"]["code"].clone())
        .collect();
    assert_eq!(
        codes,
        [json!(-32700), json!(-32600), json!(-32600), Value::Null]
    );
    assert_eq!(replies[3]["id"], 9);
}

/// Call every governed tool through the MCP JSON-RPC adapter in both protocol versions.
#[tokio::test]
async fn every_governed_tool_reaches_its_action() {
    let server = Fake::answering(Ok(json!({"fixture":true})));
    let definitions = actions();
    for stateless_protocol in [false, true] {
        let mut lines = String::new();
        for (index, action) in definitions.iter().enumerate() {
            let id = u8::try_from(index).unwrap();
            let params = json!({"name": tool_name(action), "arguments": {}});
            let line = if stateless_protocol {
                stateless(id, "tools/call", params)
            } else {
                request(id, "tools/call", &params)
            };
            lines.push_str(&line);
        }
        let replies = exchange(&server, &lines).await;
        assert_eq!(replies.len(), definitions.len());
        for (reply, action) in replies.iter().zip(&definitions) {
            assert_eq!(reply["result"]["isError"], false, "{}", action.id);
            assert_eq!(
                reply["result"]["structuredContent"],
                json!({"fixture":true})
            );
        }
        let called = std::mem::take(&mut *server.calls.lock().unwrap());
        let expected: Vec<_> = definitions
            .iter()
            .map(|action| (action.id, json!({})))
            .collect();
        assert_eq!(called, expected);
    }
}

/// MCP passes the exact challenge and issued delivery through the tool result.
#[tokio::test]
async fn the_tool_keeps_the_typed_challenge() {
    for action in actions() {
        let challenge = if action.fresh_passkey {
            json!({"kind":"passkey","purpose":"approve_action"})
        } else {
            // A future OIDC continuation uses the same result contract.
            json!({"kind":"oidc"})
        };
        let event = json!({
            "type": "challenge", "action_id": action.id, "code": "approval_needed",
            "challenge": challenge, "approval_url": "https://fixture.invalid/review",
            "user_code": "ABCD", "request_id": "fixture", "expires": 1_800_000_000,
        });
        let params = json!({"name":tool_name(&action),"arguments":{}});
        for input in [
            request(1, "tools/call", &params),
            stateless(1, "tools/call", params),
        ] {
            let server = Fake::answering(Err(ToolFailure::Challenge(event.clone())));
            let replies = exchange(&server, &input).await;
            assert_eq!(replies[0]["result"]["isError"], true, "{}", action.id);
            assert_eq!(replies[0]["result"]["structuredContent"], event);
        }
    }
}
