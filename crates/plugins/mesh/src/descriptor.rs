//! Declares Mesh coordinator actions and node CLI metadata, permissions, settings and defaults [16,187,198,201,202].
//! [`needs_admin_window`] says which actions a browser may run only soon after a passkey tap.
use infraternal_plugin_api::{
    ActionDef, Effect,
    Permission::{Any, One},
    PluginDescriptor, RoleDef,
};
const MANAGEMENT: [&str; 4] = [
    "mesh.manage_nodes",
    "mesh.manage_tags",
    "mesh.manage_grants",
    "mesh.manage_roles",
];
const READ: &[&str] = &[
    "Sign in to the server.",
    "Read the inventory allowed by your Mesh management roles.",
];
const WRITE: &[&str] = &[
    "Sign in to the server.",
    "Choose the hosts or tags covered by your Mesh management role.",
    "Submit the action and read the resulting revision.",
];
const DESTRUCTIVE: &[&str] = &[
    "Sign in to the server.",
    "Review the affected hosts, tags and grants.",
    "Confirm with your passkey.",
    "Submit the action and read the resulting revision.",
];
/// Steps for a write that creates or widens access; see [`needs_admin_window`].
const ADDS_ACCESS: &[&str] = &[
    "Sign in to the server.",
    "Choose the hosts or tags covered by your Mesh management role.",
    "Confirm with your passkey.",
    "Submit the action and read the resulting revision.",
];
/// Writes that create or widen access, or change what an access rule is called. A tag member add
/// counts because the machine gains every rule that names the tag. They are `Write` and not
/// `Destructive` because nothing is lost, so the passkey rule has to name them here (#733).
const WIDENS_ACCESS: [&str; 3] = [
    "mesh.grant.create",
    "mesh.grant.rename",
    "mesh.tag.member.add",
];

/// Whether a browser may run this Mesh action only inside the admin window its passkey
/// tap started [D333]: every destructive action, and every write that creates or widens access
/// [D209, D375 A4]. The socket checks it on admission and again inside the write transaction.
#[must_use]
pub fn needs_admin_window(action: &ActionDef) -> bool {
    action.effect == Effect::Destructive || WIDENS_ACCESS.contains(&action.id)
}
/// Explain a visible saved access rule using the current inventory.
pub const RULE_EXPLAIN: ActionDef = ActionDef {
    id: "mesh.rule.explain",
    summary: "Explain an access rule.",
    instructions: &["Choose the Mesh starter, a saved network rule, or a login rule."],
    input: infraternal_plugin_api::SchemaRef(
        r#"{"type":"object","oneOf":[{"type":"object","properties":{"kind":{"const":"starter"}},"required":["kind"],"additionalProperties":false},{"type":"object","properties":{"kind":{"const":"network"},"name":{"type":"string"}},"required":["kind","name"],"additionalProperties":false},{"type":"object","properties":{"kind":{"const":"login"},"id":{"type":"integer","minimum":1}},"required":["kind","id"],"additionalProperties":false}]}"#,
    ),
    output: infraternal_plugin_api::SchemaRef("AccessRuleExplanation"),
    target: infraternal_plugin_api::Target::Global,
    effect: Effect::Read,
    permission: One("authenticated"),
    dry_run: infraternal_plugin_api::DryRun::Unsupported,
    opens: None,
    api_scope: Some("access:read"),
    fresh_passkey: false,
};

/// Compare effective network access before and after a proposed rule change.
pub const RULE_PREVIEW: ActionDef = ActionDef {
    id: "mesh.rule.preview",
    summary: "Preview an access rule change.",
    instructions: &[
        "Choose a rule to remove or describe one to add.",
        "Follow the cursor to read more affected pairs.",
    ],
    input: infraternal_plugin_api::SchemaRef(
        r#"{"type":"object","properties":{"change":{"type":"object"},"cursor":{"type":["object","null"]},"continuation":{"type":"string"}},"required":["change"],"additionalProperties":false}"#,
    ),
    output: infraternal_plugin_api::SchemaRef("AccessRulePreview"),
    ..RULE_EXPLAIN
};

/// The mesh coordinator's actions (Access, inventory, defaults, rotation and subnet routes) with their permissions and passkey rules.
pub const ACTIONS: &[ActionDef] = &[
    RULE_EXPLAIN,
    RULE_PREVIEW,
    ActionDef {
        id: "mesh.rule.note.edit",
        summary: "Edit an access rule note",
        instructions: &[
            "Open a rule you can edit.",
            "Save the Markdown note with the version you read.",
        ],
        input: infraternal_plugin_api::SchemaRef(
            r#"{"type":"object","properties":{"rule":{"type":"object"},"markdown":{"type":"string","maxLength":4096},"expected_version":{"type":"integer","minimum":0},"edit_stamp":{"type":"integer","minimum":0}},"required":["rule","markdown","expected_version","edit_stamp"],"additionalProperties":false}"#,
        ),
        output: infraternal_plugin_api::SchemaRef("AccessRuleNote"),
        effect: Effect::Write,
        api_scope: None,
        ..RULE_EXPLAIN
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.route.list",
        summary: "List subnet routes",
        instructions: &[
            "Sign in as the server owner.",
            "Read every network a machine advertises, whether it is approved, and why a waiting one would be refused.",
        ],
        input: infraternal_plugin_api::SchemaRef("Empty"),
        output: infraternal_plugin_api::SchemaRef("MeshRoutes"),
        permission: One("server.configure"),
        effect: Effect::Read,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.route.approve",
        summary: "Approve a subnet route",
        instructions: &[
            "Sign in as the server owner.",
            "Pick a network a machine advertises from mesh.route.list.",
            "Confirm with your passkey; overlapping and unroutable networks are refused with the reason.",
            "Forwarded traffic is masqueraded unless masquerade is false.",
        ],
        input: infraternal_plugin_api::SchemaRef(
            r#"{"type":"object","properties":{"node_id":{"type":"integer","minimum":1},"network":{"type":"string"},"masquerade":{"type":"boolean","default":true}},"required":["node_id","network"],"additionalProperties":false}"#,
        ),
        output: infraternal_plugin_api::SchemaRef("MeshRouteChange"),
        permission: One("server.configure"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.route.revoke",
        summary: "Revoke a subnet route",
        instructions: &[
            "Sign in as the server owner.",
            "Confirm with your passkey; the network stops being routed and the arrows to it are removed.",
        ],
        input: infraternal_plugin_api::SchemaRef(
            r#"{"type":"object","properties":{"route_id":{"type":"integer","minimum":1}},"required":["route_id"],"additionalProperties":false}"#,
        ),
        output: infraternal_plugin_api::SchemaRef("MeshRouteChange"),
        permission: One("server.configure"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.route.decline",
        summary: "Decline a subnet route",
        instructions: &[
            "Sign in as the server owner.",
            "Pick a network waiting for approval from mesh.route.list.",
            "It stops waiting and stays declined when the machine advertises it again; approving it later still works.",
        ],
        input: infraternal_plugin_api::SchemaRef(
            r#"{"type":"object","properties":{"route_id":{"type":"integer","minimum":1}},"required":["route_id"],"additionalProperties":false}"#,
        ),
        output: infraternal_plugin_api::SchemaRef("MeshRouteChange"),
        permission: One("server.configure"),
        effect: Effect::Write,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.default.get",
        summary: "Read the Mesh starter rule",
        instructions: &[
            "Sign in as the server owner.",
            "Read the stored Mesh default. A new mesh starts with Allow.",
        ],
        input: infraternal_plugin_api::SchemaRef("Empty"),
        output: infraternal_plugin_api::SchemaRef("MeshDefault"),
        permission: One("server.configure"),
        effect: Effect::Read,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.default.preview",
        summary: "Preview replacing the Mesh starter rule",
        instructions: &[
            "Sign in as the server owner.",
            "Preview member pairs that would lose reach under the proposed default.",
            "Follow next_cursor to review more affected member pairs at this revision.",
            "Use mesh.default.set with this revision to apply after a fresh passkey confirmation.",
        ],
        input: infraternal_plugin_api::SchemaRef("MeshDefaultPreview"),
        output: infraternal_plugin_api::SchemaRef("MeshReachPreview"),
        permission: One("server.configure"),
        effect: Effect::Read,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.default.set",
        summary: "Replace the Mesh starter rule",
        instructions: &[
            "Sign in as the server owner.",
            "Preview member pairs that would lose reach under the proposed default.",
            "Confirm with your passkey and submit the preview revision to apply.",
        ],
        input: infraternal_plugin_api::SchemaRef("MeshDefaultSet"),
        output: infraternal_plugin_api::SchemaRef("MeshDefault"),
        permission: One("server.configure"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.rotation.get",
        summary: "Read Mesh key rotation",
        instructions: &[
            "Sign in as the server owner.",
            "Read the Mesh key rotation interval and each host's current schedule.",
        ],
        input: infraternal_plugin_api::SchemaRef("Empty"),
        output: infraternal_plugin_api::SchemaRef("MeshRotationSettings"),
        permission: One("server.configure"),
        effect: Effect::Read,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Global,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.rotation.interval.set",
        summary: "Change Mesh key rotation interval",
        instructions: &[
            "Sign in as the server owner.",
            "Confirm the new interval with your passkey.",
            "Submit the revision returned by mesh.rotation.get.",
        ],
        input: infraternal_plugin_api::SchemaRef("MeshRotationIntervalSet"),
        output: infraternal_plugin_api::SchemaRef("MeshRotationInterval"),
        permission: One("server.configure"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.list",
        summary: "List Mesh inventory",
        instructions: READ,
        input: infraternal_plugin_api::SchemaRef("MeshFilter"),
        output: infraternal_plugin_api::SchemaRef("MeshSnapshot"),
        permission: Any(&MANAGEMENT),
        effect: Effect::Read,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.node.enroll",
        summary: "Enroll a host",
        instructions: WRITE,
        input: infraternal_plugin_api::SchemaRef("NodeEnroll"),
        output: infraternal_plugin_api::SchemaRef("Enrollment"),
        permission: One("mesh.manage_nodes"),
        effect: Effect::Write,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.node.observe",
        summary: "Record host liveness",
        instructions: WRITE,
        input: infraternal_plugin_api::SchemaRef("NodeObservation"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_nodes"),
        effect: Effect::Write,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.node.rename",
        summary: "Rename a host",
        instructions: WRITE,
        input: infraternal_plugin_api::SchemaRef("NodeRename"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_nodes"),
        effect: Effect::Write,
    },
    DELETE_NODE,
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.tag.create",
        summary: "Create a tag",
        instructions: WRITE,
        input: infraternal_plugin_api::SchemaRef("NamedInput"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_tags"),
        effect: Effect::Write,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.tag.rename",
        summary: "Rename a tag",
        instructions: WRITE,
        input: infraternal_plugin_api::SchemaRef("RenameInput"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_tags"),
        effect: Effect::Write,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.tag.delete",
        summary: "Remove a tag",
        instructions: DESTRUCTIVE,
        input: infraternal_plugin_api::SchemaRef("NamedInput"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_tags"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.tag.member.add",
        summary: "Add a host to a tag",
        instructions: ADDS_ACCESS,
        input: infraternal_plugin_api::SchemaRef("MembershipInput"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_tags"),
        effect: Effect::Write,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.tag.member.remove",
        summary: "Remove a host from a tag",
        instructions: DESTRUCTIVE,
        input: infraternal_plugin_api::SchemaRef("MembershipInput"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_tags"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.grant.create",
        summary: "Create a named grant",
        instructions: ADDS_ACCESS,
        input: infraternal_plugin_api::SchemaRef("GrantCreate"),
        output: infraternal_plugin_api::SchemaRef("GrantCreated"),
        permission: One("mesh.manage_grants"),
        effect: Effect::Write,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.grant.move",
        summary: "Move a grant endpoint",
        instructions: DESTRUCTIVE,
        input: infraternal_plugin_api::SchemaRef("GrantMove"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_grants"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.grant.delete",
        summary: "Remove a grant",
        instructions: DESTRUCTIVE,
        input: infraternal_plugin_api::SchemaRef("NamedInput"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_grants"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Unsupported,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.grant.rename",
        summary: "Rename a grant",
        instructions: ADDS_ACCESS,
        input: infraternal_plugin_api::SchemaRef("RenameInput"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_grants"),
        effect: Effect::Write,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.role.define",
        summary: "Define a Mesh role",
        instructions: DESTRUCTIVE,
        input: infraternal_plugin_api::SchemaRef("RoleDefinition"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_roles"),
        effect: Effect::Destructive,
    },
    ActionDef {
        target: infraternal_plugin_api::Target::Node,
        dry_run: infraternal_plugin_api::DryRun::Required,
        opens: None,
        api_scope: None,
        fresh_passkey: false,
        id: "mesh.role.assign",
        summary: "Assign a Mesh role",
        instructions: DESTRUCTIVE,
        input: infraternal_plugin_api::SchemaRef("RoleAssignment"),
        output: infraternal_plugin_api::SchemaRef("Revision"),
        permission: One("mesh.manage_roles"),
        effect: Effect::Destructive,
    },
    PUBLISH_LIST,
    PUBLISH_MARK,
    PUBLISH_UNMARK,
];

/// Who may use the publish node actions, said the same way on every surface.
const PUBLISH_WHO: &str = "You need to be the owner or an administrator, or hold a Mesh role with mesh.manage_nodes that covers every tag of the node. An untagged node needs a role with no tag limit. The web app uses the server's browser admin window. A key needs the mesh:write scope. On the server machine, root or the server's account can run it directly.";
/// The input that names one node for a publish assignment.
const PUBLISH_NODE_INPUT: infraternal_plugin_api::SchemaRef = infraternal_plugin_api::SchemaRef(
    r#"{"type":"object","properties":{"node":{"type":"string","minLength":1,"maxLength":253,"description":"Mesh name or node number."}},"required":["node"],"additionalProperties":false}"#,
);

/// Remove one Mesh member after an exact passkey approval (D427).
pub const DELETE_NODE: ActionDef = ActionDef {
    target: infraternal_plugin_api::Target::Node,
    dry_run: infraternal_plugin_api::DryRun::Required,
    opens: None,
    api_scope: None,
    fresh_passkey: true,
    id: "mesh.node.delete",
    summary: "Remove a host",
    instructions: &[
        "Sign in to the server.",
        "Review the affected nodes and access rules.",
        "Approve this exact removal with your passkey.",
    ],
    input: infraternal_plugin_api::SchemaRef("NodeIdInput"),
    output: infraternal_plugin_api::SchemaRef("Revision"),
    permission: One("mesh.manage_nodes"),
    effect: Effect::Destructive,
};

/// List the mesh nodes that hold the Publish role (#640, D410).
pub const PUBLISH_LIST: ActionDef = ActionDef {
    id: "mesh.publish.assignment.list",
    summary: "List the publish nodes.",
    instructions: &[
        "Read the mesh nodes that hold the Publish role; the list shows role assignments, not each node's local state.",
        "A Mesh role scoped to tags lists only the nodes it covers.",
        "A long list comes in pages: pass next_after as after to read the rest.",
    ],
    input: infraternal_plugin_api::SchemaRef(
        r#"{"type":"object","properties":{"after":{"type":"integer","minimum":0,"description":"Continue after this node number."}},"additionalProperties":false}"#,
    ),
    output: infraternal_plugin_api::SchemaRef("PublishNodes"),
    permission: One("mesh.manage_nodes"),
    effect: Effect::Read,
    target: infraternal_plugin_api::Target::Global,
    dry_run: infraternal_plugin_api::DryRun::Unsupported,
    opens: None,
    api_scope: Some("mesh:read"),
    fresh_passkey: false,
};
/// Give one eligible mesh node the Publish role (#640, D410).
pub const PUBLISH_MARK: ActionDef = ActionDef {
    id: "mesh.publish.assignment.mark",
    summary: "Make a mesh node a publish node.",
    instructions: &[
        "Give the mesh name or node number.",
        "Only a Linux node installed as root can be a publish node.",
        PUBLISH_WHO,
    ],
    input: PUBLISH_NODE_INPUT,
    output: infraternal_plugin_api::SchemaRef("PublishAssignment"),
    permission: One("mesh.manage_nodes"),
    effect: Effect::Write,
    target: infraternal_plugin_api::Target::Node,
    dry_run: infraternal_plugin_api::DryRun::Unsupported,
    opens: None,
    api_scope: Some("mesh:write"),
    fresh_passkey: false,
};
/// Take the Publish role away from one mesh node (#640, D410).
pub const PUBLISH_UNMARK: ActionDef = ActionDef {
    id: "mesh.publish.assignment.unmark",
    summary: "Remove the Publish role from a mesh node.",
    instructions: &["Give the mesh name or node number.", PUBLISH_WHO],
    input: PUBLISH_NODE_INPUT,
    output: infraternal_plugin_api::SchemaRef("PublishAssignment"),
    permission: One("mesh.manage_nodes"),
    effect: Effect::Write,
    target: infraternal_plugin_api::Target::Node,
    dry_run: infraternal_plugin_api::DryRun::Unsupported,
    opens: None,
    api_scope: Some("mesh:write"),
    fresh_passkey: false,
};
/// The publish node actions every surface runs through the one authority check (D318, D410,
/// #686). The admitted node's own `mesh.publish.assignment` control message is separate: it
/// carries the coordinator's decision to the node.
pub const PUBLISH_ACTIONS: [ActionDef; 3] = [PUBLISH_LIST, PUBLISH_MARK, PUBLISH_UNMARK];
/// The server part requires an existing server; a future node part joins this same plugin [201].
pub const DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    defaults: &[infraternal_plugin_api::SettingDefault {
        id: "default_policy",
        value: infraternal_plugin_api::DefaultValue::Text("Allow"),
    }],
    dependencies: &[],
    can_enable_components: &[],
    events: &[],
    streams: &[],
    id: "mesh",
    api: infraternal_plugin_api::API_VERSION,
    actions: ACTIONS,
    topics: &["mesh"],
    settings: Some(infraternal_plugin_api::SchemaRef(
        r#"{"type":"object","properties":{"enabled":{"type":"boolean","default":true},"default_policy":{"type":"string","title":"Mesh default","enum":["Allow","Deny"],"default":"Allow"}},"additionalProperties":false}"#,
    )),
    roles: &[RoleDef {
        id: "server",
        requires: &["server"],
        default_enabled: true,
    }],
    max_frame_len: crate::api::MAX_MESH_FRAME_LEN,
    unavailable: br#"{"error":"mesh unavailable"}"#,
    unavailable_event: br#"{"type":"error","error":"mesh unavailable"}"#,
};

/// Bind public node commands and coordinator declarations inside their owning plugin.
#[must_use]
pub fn cli_plugin() -> infraternal_plugin_api::PluginDefinition {
    use infraternal_plugin_api::ActionTarget;
    #[cfg(any(
        all(feature = "agent", target_os = "linux"),
        all(feature = "agent", target_os = "macos")
    ))]
    use infraternal_plugin_api::JsonSchema;
    let mut plugin = if infraternal_plugin_api::PLACEHOLDERS {
        DESCRIPTOR.cli_plugin(ActionTarget::Global)
    } else {
        infraternal_plugin_api::PluginDefinition::new(DESCRIPTOR.id, "", [])
    };
    "Link your machines privately and see how they reach each other."
        .clone_into(&mut plugin.description);
    #[cfg(all(feature = "agent", target_os = "linux"))]
    for mut action in crate::node_actions::DESCRIPTOR
        .cli_plugin(ActionTarget::Host)
        .actions
    {
        action.availability = infraternal_plugin_api::ActionAvailability::Available;
        action.cli_handler = infraternal_plugin_api::CliHandler::NodeComponent;
        "Use this action on the running local infraternal agent."
            .clone_into(&mut action.when_to_use);
        action.safety.notes.clear();
        // Scripts and tests use these; people do not need them in help.
        action.cli_hidden_inputs = vec!["input_stdin".to_owned(), "state".to_owned()];
        action.input_schema = JsonSchema::object(
            [
                (
                    "state".to_owned(),
                    JsonSchema::string(
                        "Runtime folder of the infraternal agent, if not the default.",
                    ),
                ),
                (
                    "input_stdin".to_owned(),
                    JsonSchema::boolean("Read the request as JSON from standard input."),
                ),
            ],
            std::iter::empty(),
        );
        if action.command == ["mesh", "up"] {
            // Preserve the declared SSH request flag; unsupported node inputs
            // remain refused by the component rather than claiming SSH is live.
            action.input_schema.properties.insert(
                "ssh".to_owned(),
                JsonSchema::boolean("Also turn on SSH access over the mesh."),
            );
        }
        if action.command == ["mesh", "routes", "advertise"]
            || action.command == ["mesh", "routes", "withdraw"]
        {
            // The networks are typed after the command, as in
            // `infraternal mesh routes advertise 192.168.1.0/24 10.20.0.0/16` (D197 M3).
            action.input_schema.properties.insert(
                "networks".to_owned(),
                JsonSchema::array(
                    JsonSchema::string("A network such as 192.168.1.0/24."),
                    "The networks, each as address/prefix.",
                ),
            );
            if action.command[2] == "advertise" {
                action.input_schema.required.push("networks".to_owned());
            }
            action.cli_positionals = vec!["networks".to_owned()];
        }
        plugin.actions.push(action);
    }
    #[cfg(all(feature = "agent", target_os = "macos"))]
    for mut action in crate::policy::cli::actions() {
        action.availability = infraternal_plugin_api::ActionAvailability::Available;
        action.cli_handler = infraternal_plugin_api::CliHandler::MeshService;
        action.examples.clear();
        action.instructions = match action.command.last().map(String::as_str) {
            Some("up") => vec![
                "Run this command on the Mac that should join the configured Mesh.".to_owned(),
                "Approve the one-time administrator prompt to start the system service.".to_owned(),
            ],
            Some("down") => {
                vec!["Stop the system service and disconnect this Mac from the Mesh.".to_owned()]
            }
            _ => vec!["Read whether the system Mesh service is running.".to_owned()],
        };
        action.input_schema = if matches!(
            action.command.last().map(String::as_str),
            Some("up" | "down")
        ) {
            action.cli_hidden_inputs = vec!["system_service".to_owned()];
            JsonSchema::object(
                [(
                    "system_service".to_owned(),
                    JsonSchema::boolean("Internal service-control request."),
                )],
                std::iter::empty(),
            )
        } else {
            JsonSchema::empty_object()
        };
        plugin.actions.push(action);
    }
    #[cfg(not(any(
        all(feature = "agent", target_os = "linux"),
        all(feature = "agent", target_os = "macos")
    )))]
    plugin.actions.extend(crate::policy::cli::plugin().actions);
    plugin
}

#[cfg(all(test, feature = "agent", target_os = "macos"))]
mod macos_cli_tests {
    use super::cli_plugin;
    use infraternal_plugin_api::{ActionAvailability, CliHandler};

    #[test]
    fn macos_mesh_lifecycle_actions_use_the_system_service() {
        let plugin = cli_plugin();
        for command in [
            &["mesh", "up"][..],
            &["mesh", "down"][..],
            &["mesh", "status"][..],
        ] {
            let action = plugin
                .actions
                .iter()
                .find(|action| {
                    action
                        .command
                        .iter()
                        .map(String::as_str)
                        .eq(command.iter().copied())
                })
                .unwrap_or_else(|| panic!("missing mesh action {command:?}"));
            assert_eq!(action.availability, ActionAvailability::Available);
            assert_eq!(action.cli_handler, CliHandler::MeshService);
        }
    }
}

#[cfg(test)]
mod rotation_action_tests {
    //! The socket adapter grants fresh-passkey context only to destructive actions.
    use super::*;

    /// The coordinator descriptor passes the plugin API's own checks; a server refuses to start
    /// with one that does not (a destructive action without a required dry run, for example).
    #[test]
    fn the_coordinator_descriptor_is_valid() {
        assert_eq!(DESCRIPTOR.validate(), Ok(()));
        #[cfg(all(feature = "agent", any(target_os = "linux", target_os = "macos")))]
        assert_eq!(crate::node_actions::DESCRIPTOR.validate(), Ok(()));
    }

    /// Changing the rotation interval is a destructive action, so the socket adapter requires a fresh passkey for it.
    #[test]
    fn changing_rotation_interval_requires_fresh_confirmation() {
        assert!(ACTIONS.iter().any(|action| {
            action.id == "mesh.rotation.interval.set"
                && action.effect == Effect::Destructive
                && action.dry_run == infraternal_plugin_api::DryRun::Required
        }));
    }
}
