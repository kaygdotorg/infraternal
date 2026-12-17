-- SPDX-License-Identifier: AGPL-3.0-only
-- The server's whole schema before the first numbered release, in one file (D347 as amended,
-- #1137). It replaces every earlier migration; later changes are new timestamped files after it.
-- Its version sorts below every timestamped file so it always runs first on a fresh database.
CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner INTEGER NOT NULL CHECK(owner IN (0,1)), recovery_hash TEXT NOT NULL, username TEXT NOT NULL DEFAULT '', display_name TEXT NOT NULL DEFAULT '', recovery_version INTEGER NOT NULL DEFAULT 1 CHECK(recovery_version IN (1,2)), recovery_wrap_version INTEGER NOT NULL DEFAULT 1 CHECK(recovery_wrap_version IN (1,2)), admin INTEGER NOT NULL DEFAULT 0 CHECK(admin IN (0,1)), joined_at INTEGER NOT NULL DEFAULT 0, removed_at INTEGER);
CREATE TABLE setup (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), token_hash TEXT NOT NULL, expires BIGINT NOT NULL);
CREATE TABLE passkeys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), credential TEXT NOT NULL, prf_input TEXT, aaguid TEXT, rp_id TEXT);
CREATE TABLE wraps (user_id TEXT NOT NULL REFERENCES users(id), kind TEXT NOT NULL, key_id TEXT NOT NULL, blob TEXT NOT NULL, PRIMARY KEY(user_id,kind,key_id));
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), device TEXT NOT NULL, expires BIGINT NOT NULL, fresh BIGINT NOT NULL, unlocked INTEGER NOT NULL DEFAULT 1 CHECK (unlocked IN (0,1)), passkey_id TEXT, tap_spent INTEGER NOT NULL DEFAULT 0 CHECK (tap_spent IN (0, 1)), tap_action TEXT, login_sequence BIGINT NOT NULL DEFAULT 0 CHECK (login_sequence >= 0), native_console INTEGER NOT NULL DEFAULT 0 CHECK (native_console IN (0,1)), host_id BLOB CHECK (host_id IS NULL OR (native_console = 1 AND length(host_id) = 16)), address TEXT);
CREATE TABLE recovery (user_id TEXT PRIMARY KEY REFERENCES users(id), token_hash TEXT NOT NULL UNIQUE, ready BIGINT NOT NULL, expires BIGINT NOT NULL);
CREATE TABLE approvals (token_hash TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL, device TEXT NOT NULL, user_id TEXT REFERENCES users(id), expires BIGINT NOT NULL, kind TEXT NOT NULL DEFAULT 'sign_in'
    CHECK (kind IN ('sign_in', 'join_machine')), request_json TEXT, approved_session_hash TEXT, inspect_attempts INTEGER NOT NULL DEFAULT 0
    CHECK (inspect_attempts BETWEEN 0 AND 5), lifetime INTEGER NOT NULL DEFAULT 86400, link_offer BLOB
    CHECK (link_offer IS NULL OR length(link_offer) BETWEEN 58 AND 221), link_identity_key BLOB
    CHECK (link_identity_key IS NULL OR length(link_identity_key) = 1984), link_tag BLOB
    CHECK (link_tag IS NULL OR length(link_tag) = 32), link_refused TEXT
    CHECK (link_refused IS NULL OR link_refused = 'anchor_refused'));
CREATE TABLE api_keys (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), device TEXT NOT NULL, scopes TEXT NOT NULL, renewed_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL DEFAULT 0, dead INTEGER NOT NULL DEFAULT 0 CHECK (dead IN (0, 1)), hard_expires_at INTEGER, inactivity_seconds INTEGER
    CHECK (inactivity_seconds BETWEEN 0 AND 4294967295), id TEXT, inventory_order INTEGER);
CREATE TABLE terminal_sessions (
    id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL,
    last_seen BIGINT NOT NULL,
    input_acked BIGINT NOT NULL DEFAULT 0 CHECK (input_acked >= 0),
    closed_at BIGINT,
    exit_status INTEGER
, input_acked_u64 BLOB NOT NULL DEFAULT X'0000000000000000'
    CHECK (length(input_acked_u64) = 8), remote_host_id BLOB REFERENCES remote_hosts(id) ON DELETE RESTRICT
    CHECK (remote_host_id IS NULL OR length(remote_host_id) = 16));
CREATE TABLE websocket_connections (
    connection_id BLOB PRIMARY KEY NOT NULL CHECK (length(connection_id) = 16),
    token_hash BLOB NOT NULL CHECK (length(token_hash) = 32),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL,
    expires_at BIGINT,
    active INTEGER NOT NULL CHECK (active IN (0, 1))
);
CREATE TABLE terminal_writers (
    writer_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (writer_id <= 2147483647),
    connection_id BLOB NOT NULL REFERENCES websocket_connections(connection_id) ON DELETE CASCADE,
    client_stream INTEGER NOT NULL CHECK (client_stream > 0 AND client_stream % 2 = 1),
    session_id BLOB NOT NULL REFERENCES terminal_sessions(id) ON DELETE CASCADE,
    input_acked BLOB NOT NULL DEFAULT X'0000000000000000' CHECK (length(input_acked) = 8),
    UNIQUE (connection_id, client_stream)
);
CREATE TABLE recovery_audit (
    id INTEGER PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    event TEXT NOT NULL CHECK(event IN ('start','cancel','complete')),
    occurred_at BIGINT NOT NULL
);
CREATE TABLE mesh_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL CHECK (revision >= 0)
, node_id_high_water INTEGER NOT NULL DEFAULT 0
    CHECK (node_id_high_water >= 0), authority_epoch TEXT);
CREATE TABLE mesh_nodes (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
    last_seen BIGINT,
    last_rtt_us BIGINT CHECK (last_rtt_us IS NULL OR last_rtt_us >= 0)
, dataplane_host TEXT, endpoint TEXT, name_source TEXT NOT NULL DEFAULT 'hand'
    CHECK (name_source IN ('hand','server','record','reported','placeholder')), name_claim TEXT, key_rotation_supported INTEGER NOT NULL DEFAULT 0
    CHECK (key_rotation_supported IN (0, 1)), authority_epoch_supported INTEGER
    CHECK (authority_epoch_supported IS NULL OR authority_epoch_supported IN (0, 1)), reflexive_endpoint TEXT, lan_endpoints TEXT, candidates_supported INTEGER NOT NULL DEFAULT 0
    CHECK (candidates_supported IN (0, 1)), reflexive_history TEXT, ipv6_supported INTEGER NOT NULL DEFAULT 0
    CHECK (ipv6_supported IN (0, 1)), ipv4_only INTEGER NOT NULL DEFAULT 0
    CHECK (ipv4_only IN (0, 1)), routes_supported INTEGER NOT NULL DEFAULT 0
    CHECK (routes_supported IN (0, 1)), side_port_supported INTEGER NOT NULL DEFAULT 0
    CHECK (side_port_supported IN (0, 1)), side_port INTEGER NOT NULL DEFAULT 0
    CHECK (side_port IN (0, 1)), publish_assigned INTEGER NOT NULL DEFAULT 0 CHECK (publish_assigned IN (0, 1)), global_endpoint TEXT, relay_reflexive_endpoint TEXT);
CREATE TABLE mesh_tags (
    name TEXT PRIMARY KEY COLLATE BINARY,
    created_at BIGINT NOT NULL
);
CREATE TABLE mesh_tag_members (
    tag_name TEXT NOT NULL REFERENCES mesh_tags(name) ON UPDATE CASCADE ON DELETE CASCADE,
    node_id INTEGER NOT NULL REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    PRIMARY KEY(tag_name, node_id)
) WITHOUT ROWID;
CREATE TABLE mesh_roles (
    name TEXT PRIMARY KEY COLLATE BINARY,
    created_at BIGINT NOT NULL
);
CREATE TABLE mesh_role_actions (
    role_name TEXT NOT NULL REFERENCES mesh_roles(name) ON UPDATE CASCADE ON DELETE CASCADE,
    action TEXT NOT NULL,
    scope_tag TEXT REFERENCES mesh_tags(name) ON UPDATE CASCADE ON DELETE CASCADE,
    PRIMARY KEY(role_name, action, scope_tag)
);
CREATE TABLE mesh_user_roles (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_name TEXT NOT NULL REFERENCES mesh_roles(name) ON UPDATE CASCADE ON DELETE CASCADE,
    PRIMARY KEY(user_id, role_name)
) WITHOUT ROWID;
CREATE TABLE mesh_audit (
    id INTEGER PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    revision INTEGER NOT NULL,
    occurred_at BIGINT NOT NULL,
    detail_json TEXT NOT NULL
);
CREATE TABLE plugin_settings (
    role TEXT NOT NULL,
    plugin TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)), settings TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(settings)),
    PRIMARY KEY (role, plugin)
) WITHOUT ROWID;
CREATE TABLE remote_hosts (
    id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16),
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    mode TEXT NOT NULL CHECK (mode IN ('rootless', 'rootful', 'device')),
    execution_uid BIGINT CHECK ((mode = 'device') = (execution_uid IS NULL) AND (execution_uid IS NULL OR execution_uid BETWEEN 0 AND 4294967295)),
    created_at BIGINT NOT NULL CHECK (created_at >= 0),
    revoked_at BIGINT CHECK (revoked_at >= created_at),
    hostname TEXT CHECK(hostname IS NULL OR length(hostname) BETWEEN 1 AND 63),
    reported_os TEXT,
    device_approved INTEGER NOT NULL DEFAULT 0 CHECK (device_approved IN (0, 1)),
    device_os TEXT CHECK (device_os IS NULL OR length(device_os) BETWEEN 1 AND 256),
    CHECK (mode != 'rootful' OR execution_uid = 0),
    CHECK (mode != 'rootless' OR execution_uid != 0)
);
CREATE TABLE ca_administrators (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    generation INTEGER NOT NULL CHECK(generation > 0),
    active INTEGER NOT NULL CHECK(active IN (0, 1))
, copy_pending INTEGER NOT NULL DEFAULT 0
CHECK (copy_pending IN (0, 1)));
CREATE TABLE server_ssh_key (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    public_key BLOB NOT NULL CHECK (length(public_key) = 32),
    envelope BLOB NOT NULL CHECK (length(envelope) BETWEEN 1 AND 65536)
);
CREATE TABLE remote_host_bootstrap (
    host_id BLOB PRIMARY KEY NOT NULL REFERENCES remote_hosts(id) ON DELETE RESTRICT,
    address TEXT NOT NULL CHECK(length(address) BETWEEN 1 AND 1024),
    trust_lookup TEXT CHECK(length(trust_lookup) BETWEEN 1 AND 512)
, os TEXT CHECK(os IS NULL OR length(os) BETWEEN 1 AND 256), linux_at_enrollment INTEGER NOT NULL DEFAULT 0
    CHECK(linux_at_enrollment IN (0, 1)));
CREATE TABLE remote_host_removals (
    host_id BLOB PRIMARY KEY NOT NULL REFERENCES remote_hosts(id) ON DELETE RESTRICT,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    requested_at BIGINT NOT NULL CHECK(requested_at >= 0),
    uninstall INTEGER NOT NULL CHECK(uninstall IN (0,1)),
    host_cleanup TEXT NOT NULL CHECK(host_cleanup IN ('pending','requested','unreachable','retained')),
    completed_at BIGINT CHECK(completed_at >= requested_at)
, retained TEXT);
CREATE TABLE mesh_dataplane (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    allocation_json TEXT CHECK (allocation_json IS NULL OR json_valid(allocation_json)),
    default_policy TEXT CHECK (default_policy IS NULL OR default_policy IN ('allow','deny'))
, rotation_period_secs INTEGER NOT NULL DEFAULT 604800
    CHECK (rotation_period_secs > 0));
CREATE TABLE mesh_dataplane_removed (
    host TEXT PRIMARY KEY
, removed_at INTEGER NOT NULL DEFAULT 0 CHECK (removed_at >= 0)) WITHOUT ROWID;
CREATE TABLE remote_bootstrap_retirement_intents (
    host_id BLOB PRIMARY KEY NOT NULL REFERENCES remote_hosts(id) ON DELETE CASCADE
);
CREATE TABLE canvas_heads (
    account TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK(revision >= 0),
    document TEXT NOT NULL,
    initialized INTEGER NOT NULL CHECK(initialized IN (0,1))
, receipt_count INTEGER NOT NULL DEFAULT 0 CHECK(receipt_count >= 0));
CREATE TABLE canvas_operations (
    account TEXT NOT NULL REFERENCES canvas_heads(account) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    event TEXT NOT NULL,
    PRIMARY KEY(account, revision)
);
CREATE TABLE canvas_snapshots (
    account TEXT PRIMARY KEY REFERENCES canvas_heads(account) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    document TEXT NOT NULL
);
CREATE TABLE canvas_receipts (
    account TEXT NOT NULL REFERENCES canvas_heads(account) ON DELETE CASCADE,
    op_id TEXT NOT NULL,
    request TEXT NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY(account, op_id)
);
CREATE TABLE canvas_closed (
    account TEXT NOT NULL REFERENCES canvas_heads(account) ON DELETE CASCADE,
    window_id TEXT NOT NULL,
    PRIMARY KEY(account, window_id)
);
CREATE TABLE terminal_startup_hints (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    enabled INTEGER CHECK(enabled IN (0,1)),
    shown INTEGER NOT NULL DEFAULT 0 CHECK(shown IN (0,1)),
    PRIMARY KEY(user_id,host)
);
CREATE TABLE preferred_accounts (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    account TEXT NOT NULL CHECK(length(account) BETWEEN 1 AND 32)
);
CREATE TABLE preferred_host_accounts (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host_id BLOB NOT NULL CHECK(length(host_id) IN (0,16)),
    account TEXT NOT NULL CHECK(length(account) BETWEEN 1 AND 32),
    PRIMARY KEY(user_id,host_id)
);
CREATE TABLE server_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    api_key_lifetime_days INTEGER NOT NULL DEFAULT 30 CHECK (api_key_lifetime_days BETWEEN 1 AND 365)
, api_key_time_high_water INTEGER NOT NULL DEFAULT 0, logs_collector BLOB, logs_generation BLOB, passkey_rp_id TEXT, server_agent_host_id BLOB
    CHECK (server_agent_host_id IS NULL OR length(server_agent_host_id) = 16));
CREATE TABLE recovery_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    elapsed BIGINT NOT NULL CHECK(elapsed>=0)
);
CREATE TABLE wire_writer_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    value INTEGER NOT NULL CHECK(value>=0 AND value<=2147483647)
) STRICT;
CREATE TABLE remote_join_tokens (
    host_id BLOB PRIMARY KEY NOT NULL REFERENCES remote_hosts(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('rootless', 'rootful', 'device')),
    digest BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
    issued_at BIGINT NOT NULL CHECK (issued_at >= 0),
    expires_at BIGINT NOT NULL CHECK (
        expires_at > issued_at AND expires_at - issued_at IN (600, 900)
    ),
    consumed_at BIGINT CHECK (consumed_at >= issued_at AND consumed_at < expires_at),
    expected_key_digest BLOB CHECK (
        expected_key_digest IS NULL OR length(expected_key_digest) = 32
    ),
    key_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (key_algorithm IN ('ed25519', 'p256') AND (key_algorithm = 'p256') = (mode = 'device'))
);
CREATE TABLE api_action_audit (
    id INTEGER PRIMARY KEY,
    key_id TEXT NOT NULL,
    person_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    target_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'complete', 'denied', 'failed')),
    occurred_at INTEGER NOT NULL,
    completed_at INTEGER,
    result TEXT
);
CREATE TABLE api_read_audit (
    key_id TEXT NOT NULL,
    person_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    minute INTEGER NOT NULL,
    calls INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    PRIMARY KEY (key_id, action_id, minute)
) WITHOUT ROWID;
CREATE TABLE login_rules (
    id INTEGER PRIMARY KEY,
    subject TEXT REFERENCES users(id) ON DELETE CASCADE,
    account_kind TEXT NOT NULL CHECK (account_kind IN ('own', 'any', 'named')),
    account TEXT CHECK (
        (account_kind = 'named') = (account IS NOT NULL)
        AND (account IS NULL OR length(account) BETWEEN 1 AND 32)
    ),
    host_id BLOB CHECK (host_id IS NULL OR length(host_id) IN (0, 16)),
    created_at BIGINT NOT NULL CHECK (created_at >= 0)
);
CREATE TABLE login_names_match (
    host_id BLOB PRIMARY KEY NOT NULL CHECK (length(host_id) IN (0, 16))
);
CREATE TABLE mesh_ssh_hosts (
    host TEXT PRIMARY KEY NOT NULL CHECK (length(host) BETWEEN 1 AND 64),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1))
);
CREATE TABLE mesh_ssh_certificates (
    digest BLOB PRIMARY KEY NOT NULL CHECK (length(digest) = 32),
    person TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    source_node INTEGER NOT NULL CHECK (source_node >= 0),
    source_address TEXT NOT NULL,
    valid_before BIGINT NOT NULL CHECK (valid_before >= 0)
);
CREATE TABLE mesh_ssh_sequence (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    value INTEGER NOT NULL CHECK (value >= 0)
);
CREATE TABLE mesh_ssh_issued (
    digest BLOB PRIMARY KEY NOT NULL CHECK (length(digest) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('person', 'host')),
    principals TEXT NOT NULL CHECK (json_valid(principals)),
    valid_before BIGINT NOT NULL CHECK (valid_before >= 0),
    issued_at BIGINT NOT NULL CHECK (issued_at >= 0)
);
CREATE TABLE mesh_node_key_rotation (
    node_id INTEGER PRIMARY KEY REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    last_rotation INTEGER NOT NULL DEFAULT (unixepoch()),
    schedule_boot_id TEXT NOT NULL DEFAULT 'unknown',
    schedule_monotonic INTEGER NOT NULL DEFAULT 0 CHECK (schedule_monotonic >= 0),
    schedule_period_secs INTEGER NOT NULL DEFAULT 604800 CHECK (schedule_period_secs > 0),
    candidate_public_key BLOB CHECK (candidate_public_key IS NULL OR length(candidate_public_key) = 32),
    previous_public_key BLOB CHECK (previous_public_key IS NULL OR length(previous_public_key) = 32),
    rotation_phase TEXT CHECK (rotation_phase IS NULL OR rotation_phase IN ('preparing', 'overlap', 'retiring', 'cleanup')),
    rotation_started_at INTEGER,
    rotation_boot_id TEXT,
    rotation_monotonic INTEGER CHECK (rotation_monotonic IS NULL OR rotation_monotonic >= 0),
    operation_id TEXT,
    sequence INTEGER NOT NULL DEFAULT 0 CHECK (sequence >= 0),
    rotation_revision INTEGER CHECK (rotation_revision IS NULL OR rotation_revision >= 0),
    local_committed INTEGER NOT NULL DEFAULT 0 CHECK (local_committed IN (0, 1)),
    CHECK (
        (rotation_phase IS NULL AND candidate_public_key IS NULL AND previous_public_key IS NULL AND rotation_started_at IS NULL AND rotation_boot_id IS NULL
            AND rotation_monotonic IS NULL AND operation_id IS NULL AND rotation_revision IS NULL
            AND local_committed = 0)
        OR
        (rotation_phase = 'preparing' AND candidate_public_key IS NULL AND previous_public_key IS NULL AND rotation_started_at IS NULL
            AND rotation_boot_id IS NULL AND rotation_monotonic IS NULL
            AND operation_id IS NOT NULL AND rotation_revision IS NULL AND local_committed = 0)
        OR
        (rotation_phase = 'overlap' AND candidate_public_key IS NOT NULL AND previous_public_key IS NOT NULL AND rotation_started_at IS NOT NULL
            AND rotation_boot_id IS NOT NULL AND rotation_monotonic IS NOT NULL
            AND operation_id IS NOT NULL AND rotation_revision IS NOT NULL AND local_committed = 0)
        OR
        (rotation_phase = 'retiring' AND candidate_public_key IS NULL AND previous_public_key IS NOT NULL AND rotation_started_at IS NOT NULL
            AND rotation_boot_id IS NOT NULL AND rotation_monotonic IS NOT NULL
            AND operation_id IS NOT NULL AND rotation_revision IS NOT NULL AND local_committed = 1)
        OR
        (rotation_phase = 'cleanup' AND candidate_public_key IS NULL AND previous_public_key IS NULL AND rotation_started_at IS NOT NULL
            AND rotation_boot_id IS NOT NULL AND rotation_monotonic IS NOT NULL
            AND operation_id IS NOT NULL AND rotation_revision IS NOT NULL AND local_committed = 1)
    )
);
CREATE TABLE mesh_node_applied (
    node_id INTEGER PRIMARY KEY REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision >= 0),
    server_instance TEXT NOT NULL
);
CREATE TABLE session_login_sequence (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    value BIGINT NOT NULL CHECK (value >= 0)
);
CREATE TABLE remote_certificate_recovery (
    host_id BLOB NOT NULL REFERENCES remote_hosts(id) ON DELETE RESTRICT
        CHECK (length(host_id) = 16),
    predecessor_fingerprint BLOB NOT NULL
        CHECK (length(predecessor_fingerprint) = 32),
    request_id BLOB NOT NULL CHECK (length(request_id) = 32),
    csr_digest BLOB NOT NULL CHECK (length(csr_digest) = 32),
    challenge BLOB NOT NULL CHECK (length(challenge) = 32),
    public_key_fingerprint BLOB NOT NULL CHECK (length(public_key_fingerprint) = 32),
    issuer_fingerprint BLOB NOT NULL CHECK (length(issuer_fingerprint) = 32),
    issuer_generation BIGINT NOT NULL CHECK (issuer_generation > 0),
    predecessor_not_after BIGINT NOT NULL CHECK (predecessor_not_after >= 0),
    expires_at BIGINT NOT NULL CHECK (expires_at >= 0),
    certificate_fingerprint BLOB CHECK (
        certificate_fingerprint IS NULL OR length(certificate_fingerprint) = 32
    ),
    certificate_der BLOB CHECK (certificate_der IS NULL OR length(certificate_der) > 0),
    completed_at BIGINT CHECK (completed_at IS NULL OR completed_at >= 0),
    PRIMARY KEY (host_id, request_id),
    CHECK (
        (certificate_fingerprint IS NULL AND certificate_der IS NULL AND completed_at IS NULL)
        OR (certificate_fingerprint IS NOT NULL AND certificate_der IS NOT NULL AND completed_at IS NOT NULL)
    )
);
CREATE TABLE remote_login_cleanup (
    host_id BLOB PRIMARY KEY REFERENCES remote_hosts(id) ON DELETE CASCADE,
    person_id TEXT NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0 CHECK (confirmed IN (0, 1))
) STRICT;
CREATE TABLE host_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id BLOB NOT NULL CHECK (length(host_id) = 16),
    at BIGINT NOT NULL CHECK (at >= 0),
    -- The person who asked; kept as text so the log outlives the account.
    person TEXT NOT NULL CHECK (length(person) BETWEEN 1 AND 64),
    kind TEXT NOT NULL CHECK (kind IN (
        'privilege.attempt',
        'privilege.wrong',
        'privilege.locked',
        'privilege.denied',
        'privilege.upgraded',
        'privilege.rolled_back',
        'privilege.failed'
    )),
    -- The way in, for privilege rows.
    method TEXT CHECK (method IS NULL OR method IN ('sudo', 'doas', 'su')),
    -- The upgrade attempt this row belongs to, when there is one.
    attempt BLOB CHECK (attempt IS NULL OR length(attempt) = 16),
    -- A fixed reason word for failures and rollbacks (for example 'mismatch',
    -- 'timeout', 'join', 'start', 'handover'); never host output.
    reason TEXT CHECK (reason IS NULL OR (length(reason) BETWEEN 1 AND 32 AND reason NOT GLOB '*[^a-z_]*'))
);
CREATE TABLE remote_host_promotions (
    attempt BLOB PRIMARY KEY NOT NULL CHECK (length(attempt) = 16),
    host_id BLOB NOT NULL REFERENCES remote_hosts(id) ON DELETE CASCADE,
    -- The host admin who began it (users.id).
    person TEXT NOT NULL CHECK (length(person) BETWEEN 1 AND 64),
    -- The way in, and the account whose password it checks (B9: sudo and
    -- doas check the person's account; su checks root's).
    method TEXT NOT NULL CHECK (method IN ('sudo-nopasswd', 'sudo', 'doas', 'su')),
    account TEXT NOT NULL CHECK (account IN ('person', 'root')),
    -- The rootless identity this promotion is bound to (R7).
    from_uid INTEGER NOT NULL CHECK (from_uid BETWEEN 1 AND 4294967295),
    from_fingerprint BLOB NOT NULL CHECK (length(from_fingerprint) = 32),
    link_generation BLOB NOT NULL CHECK (length(link_generation) = 16),
    state TEXT NOT NULL DEFAULT 'open' CHECK (state IN (
        'open', 'elevating', 'installing', 'enrolled', 'handed_over',
        'wrong', 'failed', 'rolled_back', 'abandoned'
    )),
    -- 1 once a password was handed to PAM for this row (B2: a timeout or
    -- failure after typing counts as a try, because PAM may have counted it).
    tried INTEGER NOT NULL DEFAULT 0 CHECK (tried IN (0, 1)),
    -- 1 once root was reached (the password was right). The 2-try count
    -- starts again after such a row.
    rooted INTEGER NOT NULL DEFAULT 0 CHECK (rooted IN (0, 1)),
    -- The successor's one-use join token (hashed) and the staged key it is bound to.
    token_digest BLOB UNIQUE CHECK (token_digest IS NULL OR length(token_digest) = 32),
    expected_key_digest BLOB CHECK (expected_key_digest IS NULL OR length(expected_key_digest) = 32),
    -- The successor's certificate and key, set at redemption.
    successor_fingerprint BLOB UNIQUE CHECK (successor_fingerprint IS NULL OR length(successor_fingerprint) = 32),
    successor_key BLOB CHECK (successor_key IS NULL OR length(successor_key) = 32),
    started_at INTEGER NOT NULL CHECK (started_at >= 0),
    -- The whole promotion's deadline; the sweeper abandons a live row after it.
    expires_at INTEGER NOT NULL CHECK (expires_at > started_at AND expires_at - started_at <= 1800),
    ended_at INTEGER CHECK (ended_at IS NULL OR ended_at >= started_at),
    cleanup TEXT NOT NULL DEFAULT 'none' CHECK (cleanup IN ('none', 'uninstall', 'retire', 'done')), install_transaction BLOB CHECK (install_transaction IS NULL OR length(install_transaction) = 16),
    CHECK (method != 'su' OR account = 'root'),
    CHECK (method = 'su' OR account = 'person'),
    CHECK (state NOT IN ('enrolled', 'handed_over') OR successor_fingerprint IS NOT NULL),
    CHECK (cleanup != 'retire' OR state = 'handed_over'),
    CHECK (cleanup != 'uninstall' OR (state = 'abandoned' AND successor_fingerprint IS NOT NULL)),
    CHECK (state NOT IN ('installing', 'enrolled', 'handed_over', 'rolled_back') OR rooted = 1)
) STRICT;
CREATE TABLE remote_access_reports (
    host_id BLOB NOT NULL REFERENCES remote_hosts(id) ON DELETE CASCADE,
    person_id TEXT NOT NULL,
    report TEXT NOT NULL CHECK (length(CAST(report AS BLOB)) <= 32768),
    recorded_at INTEGER NOT NULL, seen_at INTEGER,
    PRIMARY KEY (host_id, person_id)
) STRICT;
CREATE TABLE mesh_routes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    network TEXT NOT NULL,
    advertised INTEGER NOT NULL DEFAULT 1 CHECK (advertised IN (0, 1)),
    approved_at INTEGER,
    approved_by TEXT,
    masquerade INTEGER NOT NULL DEFAULT 1 CHECK (masquerade IN (0, 1)), declined_at INTEGER, declined_by TEXT
    CHECK ((declined_at IS NULL) = (declined_by IS NULL)),
    CHECK ((approved_at IS NULL) = (approved_by IS NULL)),
    UNIQUE (node_id, network)
);
CREATE TABLE "mesh_grants" (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE BINARY,
    from_kind TEXT NOT NULL CHECK (from_kind IN ('node', 'tag')),
    from_value TEXT NOT NULL,
    to_kind TEXT NOT NULL CHECK (to_kind IN ('node', 'tag', 'network')),
    to_value TEXT NOT NULL,
    both_ways INTEGER NOT NULL CHECK (both_ways IN (0, 1)),
    ports_json TEXT NOT NULL,
    CHECK (to_kind != 'network' OR both_ways = 0)
);
CREATE TABLE "remote_certificates" (
    fingerprint BLOB PRIMARY KEY NOT NULL CHECK (length(fingerprint) = 32),
    host_id BLOB NOT NULL REFERENCES remote_hosts(id) ON DELETE RESTRICT,
    issuer_fingerprint BLOB NOT NULL CHECK (length(issuer_fingerprint) = 32),
    public_key BLOB NOT NULL,
    not_before BIGINT NOT NULL CHECK (not_before >= 0),
    not_after BIGINT NOT NULL CHECK (not_after > not_before AND not_after - not_before = 604800),
    revoked_at BIGINT CHECK (revoked_at >= 0),
    role TEXT NOT NULL DEFAULT 'active' CHECK (role IN ('active', 'successor')),
    execution_uid BIGINT CHECK (execution_uid IS NULL OR execution_uid BETWEEN 0 AND 4294967295),
    key_algorithm TEXT NOT NULL DEFAULT 'ed25519' CHECK (key_algorithm IN ('ed25519', 'p256')),
    CHECK (
        (key_algorithm = 'ed25519' AND length(public_key) = 32)
        OR (key_algorithm = 'p256' AND length(public_key) = 65 AND substr(public_key, 1, 1) = X'04')
    )
);
CREATE TABLE "remote_identity_rotation" (
    host_id BLOB PRIMARY KEY REFERENCES remote_hosts(id) ON DELETE CASCADE
        CHECK(length(host_id) = 16),
    sequence INTEGER NOT NULL DEFAULT 0 CHECK(sequence >= 0),
    last_completed_at INTEGER NOT NULL CHECK(last_completed_at >= 0),
    phase TEXT NOT NULL DEFAULT 'complete'
        CHECK(phase IN ('complete', 'challenged', 'issued', 'committed')),
    operation_id BLOB UNIQUE CHECK(operation_id IS NULL OR length(operation_id) = 16),
    challenge BLOB CHECK(challenge IS NULL OR length(challenge) = 32),
    predecessor_fingerprint BLOB
        CHECK(predecessor_fingerprint IS NULL OR length(predecessor_fingerprint) = 32),
    predecessor_public_key BLOB
        CHECK(predecessor_public_key IS NULL OR length(predecessor_public_key) = 32
            OR (length(predecessor_public_key) = 65 AND substr(predecessor_public_key, 1, 1) = X'04')),
    issuer_fingerprint BLOB
        CHECK(issuer_fingerprint IS NULL OR length(issuer_fingerprint) = 32),
    issuer_generation INTEGER CHECK(issuer_generation IS NULL OR issuer_generation > 0),
    started_at INTEGER CHECK(started_at IS NULL OR started_at >= 0),
    csr_digest BLOB CHECK(csr_digest IS NULL OR length(csr_digest) = 32),
    candidate_public_key BLOB
        CHECK(candidate_public_key IS NULL OR length(candidate_public_key) = 32
            OR (length(candidate_public_key) = 65 AND substr(candidate_public_key, 1, 1) = X'04')),
    candidate_fingerprint BLOB
        CHECK(candidate_fingerprint IS NULL OR length(candidate_fingerprint) = 32),
    candidate_certificate BLOB
        CHECK(candidate_certificate IS NULL OR length(candidate_certificate) BETWEEN 1 AND 8192),
    candidate_attempted_at INTEGER CHECK(candidate_attempted_at IS NULL OR candidate_attempted_at >= 0),
    CHECK(predecessor_public_key IS NULL OR candidate_public_key IS NULL
        OR length(predecessor_public_key) = length(candidate_public_key))
);
CREATE TABLE people_invites (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL UNIQUE,
    inviter TEXT NOT NULL REFERENCES users(id),
    admin INTEGER NOT NULL CHECK(admin IN (0,1)),
    expires INTEGER NOT NULL
) STRICT;
CREATE TABLE people_login_cleanup (
    person TEXT NOT NULL REFERENCES users(id),
    host BLOB NOT NULL CHECK(length(host) IN (0,16)),
    retry_at INTEGER NOT NULL DEFAULT 0,
    report TEXT,
    seen_at INTEGER,
    PRIMARY KEY (person,host)
) STRICT;
CREATE TABLE ca_copy_retirements (
    user_id TEXT NOT NULL REFERENCES users(id),
    generation INTEGER NOT NULL CHECK(generation > 0),
    PRIMARY KEY(user_id, generation)
) STRICT;
CREATE TABLE action_audit (
    id INTEGER PRIMARY KEY,
    surface TEXT NOT NULL CHECK (surface IN ('local', 'web', 'api', 'cli', 'mcp')),
    actor TEXT NOT NULL CHECK (actor IN ('local', 'session', 'key')),
    actor_id TEXT NOT NULL,
    -- NULL only for the local operator of a server that has no owner yet.
    person_id TEXT,
    action_id TEXT NOT NULL,
    target_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'complete', 'denied', 'failed')),
    -- A fixed word or sentence chosen by the server; empty when there is nothing to add.
    result TEXT NOT NULL DEFAULT '',
    occurred_at INTEGER NOT NULL,
    completed_at INTEGER,
    calls INTEGER NOT NULL DEFAULT 1,
    minute INTEGER
);
CREATE TABLE credential_proxy_nodes (
    node_id INTEGER PRIMARY KEY REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    generation INTEGER NOT NULL DEFAULT 1 CHECK (generation > 0)
, tls_identity TEXT
    CHECK (tls_identity IS NULL OR length(tls_identity) = 43)) STRICT;
CREATE TABLE credential_proxy_grants (
    id TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL UNIQUE,
    requester TEXT NOT NULL REFERENCES users(id),
    requester_key_hash TEXT NOT NULL,
    request_deadline INTEGER NOT NULL,
    proxy_node INTEGER NOT NULL REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    program_node INTEGER NOT NULL REFERENCES mesh_nodes(id) ON DELETE CASCADE,
    scope_json TEXT NOT NULL CHECK (json_valid(scope_json)),
    expires_at INTEGER,
    approved_at INTEGER,
    revoked_at INTEGER,
    CHECK (proxy_node <> program_node),
    CHECK (revoked_at IS NULL OR approved_at IS NOT NULL)
) STRICT;
CREATE TABLE node_shells (
    session BLOB PRIMARY KEY NOT NULL,
    host BLOB NOT NULL,
    person TEXT NOT NULL,
    account TEXT,
    created_at BIGINT NOT NULL
) WITHOUT ROWID;
CREATE TABLE node_ends (
    sign_in BLOB NOT NULL,
    session BLOB NOT NULL,
    host BLOB NOT NULL,
    due_at BIGINT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    give_up_at BIGINT NOT NULL, through INTEGER NOT NULL DEFAULT 9223372036854775807, claim BLOB,
    PRIMARY KEY (sign_in, session, host)
) WITHOUT ROWID;
CREATE TABLE node_rule_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL,
    applied INTEGER NOT NULL
);
CREATE TABLE node_generations (
    session BLOB PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE "node_authorizations" (
    sign_in BLOB NOT NULL,
    session BLOB NOT NULL,
    host BLOB NOT NULL,
    person TEXT NOT NULL,
    session_hash TEXT NOT NULL,
    account TEXT,
    grant_json TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    rule_rev INTEGER NOT NULL DEFAULT 0,
    stream_until INTEGER NOT NULL DEFAULT 0,
    renew_at INTEGER NOT NULL DEFAULT 0,
    -- Upper bound of a renewal that may have been delivered without its reply.
    renewal_until INTEGER NOT NULL DEFAULT 0,
    named_account TEXT,
    PRIMARY KEY (sign_in, session, host, generation)
) WITHOUT ROWID;
CREATE TABLE api_join_policies (
    key_id TEXT PRIMARY KEY REFERENCES api_keys(token_hash) ON DELETE CASCADE,
    policy_id BLOB NOT NULL UNIQUE CHECK(length(policy_id)=16),
    settings TEXT NOT NULL,
    created_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE mesh_roster_tags (
    tag_id BLOB PRIMARY KEY CHECK(length(tag_id)=16),
    name TEXT NOT NULL UNIQUE REFERENCES mesh_tags(name) ON UPDATE CASCADE ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE api_join_policy_tags (
    key_id TEXT NOT NULL REFERENCES api_join_policies(key_id) ON DELETE CASCADE,
    tag_id BLOB NOT NULL CHECK(length(tag_id)=16),
    approved_name TEXT NOT NULL,
    PRIMARY KEY(key_id,tag_id)
) WITHOUT ROWID;
CREATE TABLE api_join_hosts (
    host_id BLOB PRIMARY KEY CHECK(length(host_id)=16),
    policy_id BLOB NOT NULL CHECK(length(policy_id)=16),
    key_id TEXT REFERENCES api_keys(token_hash) ON DELETE SET NULL,
    owner_id TEXT NOT NULL REFERENCES users(id),
    shared INTEGER NOT NULL CHECK(shared IN (0,1)),
    reach_all INTEGER NOT NULL CHECK(reach_all IN (0,1)),
    offline_seconds INTEGER,
    hostname TEXT NOT NULL,
    use_number INTEGER NOT NULL CHECK(use_number>0),
    accepted_at INTEGER NOT NULL,
    UNIQUE(policy_id,use_number)
) WITHOUT ROWID;
CREATE TABLE api_join_receipts (
    key_id TEXT NOT NULL REFERENCES api_keys(token_hash) ON DELETE CASCADE,
    request_id BLOB NOT NULL CHECK(length(request_id)=16),
    accepted_at INTEGER NOT NULL,
    PRIMARY KEY(key_id, request_id)
) WITHOUT ROWID;
CREATE TABLE api_join_networks (
    key_id TEXT NOT NULL REFERENCES api_keys(token_hash) ON DELETE CASCADE,
    network TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY(key_id, network)
) WITHOUT ROWID;
CREATE TABLE api_join_inbox (
    key_id TEXT NOT NULL REFERENCES api_keys(token_hash) ON DELETE CASCADE,
    batch INTEGER NOT NULL,
    seen_at INTEGER,
    joins INTEGER NOT NULL DEFAULT 0 CHECK(joins>=0),
    PRIMARY KEY(key_id, batch)
) WITHOUT ROWID;
CREATE TABLE api_join_inbox_networks (
    key_id TEXT NOT NULL,
    batch INTEGER NOT NULL,
    network TEXT NOT NULL,
    new_network INTEGER NOT NULL CHECK(new_network IN (0,1)),
    joins INTEGER NOT NULL CHECK(joins>0),
    PRIMARY KEY(key_id, batch, network),
    FOREIGN KEY(key_id, batch) REFERENCES api_join_inbox(key_id, batch) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE api_join_removals (
    generation INTEGER PRIMARY KEY NOT NULL,
    host_id BLOB NOT NULL UNIQUE CHECK(length(host_id)=16),
    policy_id BLOB NOT NULL CHECK(length(policy_id)=16),
    owner_id TEXT REFERENCES users(id),
    hostname TEXT,
    offline_since INTEGER NOT NULL,
    removed_at INTEGER NOT NULL CHECK(removed_at>=offline_since),
    seen_at INTEGER
);
CREATE TABLE api_join_claim_replay (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    generation INTEGER NOT NULL CHECK(generation>=0)
);
CREATE TABLE api_key_inventory_sequence (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    value INTEGER NOT NULL CHECK (value >= 0)
);
CREATE TABLE api_key_ended (
    inventory_order INTEGER PRIMARY KEY CHECK (inventory_order > 0),
    id TEXT NOT NULL UNIQUE CHECK (length(id) = 64 AND id NOT GLOB '*[^0-9a-f]*'),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    scopes TEXT NOT NULL CHECK (json_valid(scopes)),
    expires_at INTEGER NOT NULL,
    hard_expires_at INTEGER,
    ended_at INTEGER NOT NULL,
    ended_by TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('revoked', 'expired'))
);
CREATE TABLE server_moves (
    id TEXT PRIMARY KEY NOT NULL,
    previous_origin TEXT NOT NULL,
    new_origin TEXT NOT NULL CHECK (new_origin <> previous_origin),
    state TEXT NOT NULL CHECK (state IN ('open', 'ended', 'cancelled')),
    started_at BIGINT NOT NULL CHECK (started_at >= 0),
    started_by TEXT NOT NULL,
    ended_at BIGINT,
    ended_by TEXT, previous_rp_id TEXT,
    CHECK ((state = 'open') = (ended_at IS NULL))
);
CREATE TABLE server_move_hosts (
    move_id TEXT NOT NULL REFERENCES server_moves(id) ON DELETE CASCADE,
    host_id BLOB NOT NULL CHECK (length(host_id) = 16),
    confirmed_at BIGINT NOT NULL CHECK (confirmed_at >= 0),
    PRIMARY KEY (move_id, host_id)
);
CREATE TABLE push_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_hash TEXT NOT NULL UNIQUE REFERENCES sessions(token_hash) ON DELETE CASCADE ON UPDATE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    endpoint TEXT NOT NULL CHECK (length(endpoint) BETWEEN 1 AND 1024),
    p256dh TEXT NOT NULL CHECK (length(p256dh) = 87),
    auth TEXT NOT NULL CHECK (length(auth) = 22),
    created_at BIGINT NOT NULL
);
CREATE TABLE push_preferences (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    approvals INTEGER NOT NULL DEFAULT 1 CHECK (approvals IN (0, 1)),
    commands INTEGER NOT NULL DEFAULT 0 CHECK (commands IN (0, 1))
);
CREATE TABLE roster_joined (
    installation_id BLOB NOT NULL CHECK (length(installation_id) = 16),
    generation BIGINT NOT NULL CHECK (generation >= 0),
    -- 1 genesis, 2 link-secret join, 3 setup key.
    source INTEGER NOT NULL CHECK (source IN (1, 2, 3)),
    joined_at BIGINT NOT NULL CHECK (joined_at >= 0),
    PRIMARY KEY (installation_id, generation)
) WITHOUT ROWID;
CREATE TABLE roster_joined_seen (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    installation_id BLOB NOT NULL,
    generation BIGINT NOT NULL,
    seen_at BIGINT NOT NULL CHECK (seen_at >= 0),
    PRIMARY KEY (user_id, installation_id, generation),
    FOREIGN KEY (installation_id, generation)
        REFERENCES roster_joined(installation_id, generation) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE roster_genesis_deployment (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    deployment BLOB NOT NULL CHECK (length(deployment) = 32),
    -- The offered keeper's delegation ID and 64-byte composite seed, kept for the same reason.
    -- Moved into the keeper folder by the finish, which drops this row.
    keeper_delegation BLOB NOT NULL CHECK (length(keeper_delegation) = 16),
    keeper_seed BLOB NOT NULL CHECK (length(keeper_seed) = 64),
    chosen_at BIGINT NOT NULL CHECK (chosen_at >= 0)
);
CREATE TABLE roster_regenesis_requested (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    requested_at BIGINT NOT NULL CHECK (requested_at >= 0),
    reset_done INTEGER NOT NULL DEFAULT 0 CHECK (reset_done IN (0, 1))
);
CREATE TABLE setup_pending (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    user_id TEXT NOT NULL UNIQUE REFERENCES users(id),
    token_hash TEXT NOT NULL
);

-- Rows the schema starts with.
INSERT INTO "mesh_state"("singleton","revision","node_id_high_water","authority_epoch") VALUES (1,0,0,NULL);
INSERT INTO "mesh_dataplane"("singleton","allocation_json","default_policy","rotation_period_secs") VALUES (1,NULL,NULL,604800);
INSERT INTO "server_settings"("id","api_key_lifetime_days","api_key_time_high_water","logs_collector","logs_generation","passkey_rp_id","server_agent_host_id") VALUES (1,30,unixepoch(),NULL,NULL,NULL,NULL);
INSERT INTO "recovery_clock"("singleton","elapsed") VALUES (1,0);
INSERT INTO "wire_writer_clock"("singleton","value") VALUES (1,0);
INSERT INTO "login_rules"("id","subject","account_kind","account","host_id","created_at") VALUES (1,NULL,'own',NULL,NULL,unixepoch());
INSERT INTO "mesh_ssh_sequence"("singleton","value") VALUES (1,0);
INSERT INTO "session_login_sequence"("singleton","value") VALUES (1,0);
INSERT INTO "node_rule_state"("singleton","revision","applied") VALUES (1,1,0);
INSERT INTO "api_join_claim_replay"("singleton","generation") VALUES (1,0);
INSERT INTO "api_key_inventory_sequence"("singleton","value") VALUES (1,0);

CREATE UNIQUE INDEX one_owner ON users(owner) WHERE owner = 1;
CREATE INDEX passkeys_user ON passkeys(user_id);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX api_keys_user ON api_keys(user_id);
CREATE INDEX approvals_user ON approvals(user_id);
CREATE INDEX approvals_expiry ON approvals(expires);
CREATE INDEX terminal_sessions_user ON terminal_sessions(user_id, last_seen);
CREATE INDEX websocket_connections_user ON websocket_connections(user_id, active, expires_at);
CREATE UNIQUE INDEX users_username_unique ON users(username);
CREATE INDEX recovery_audit_user ON recovery_audit(user_id,id);
CREATE INDEX mesh_nodes_seen ON mesh_nodes(last_seen, id);
CREATE INDEX mesh_tag_members_node ON mesh_tag_members(node_id, tag_name);
CREATE UNIQUE INDEX mesh_role_actions_global ON mesh_role_actions(role_name, action)
    WHERE scope_tag IS NULL;
CREATE INDEX mesh_role_actions_lookup ON mesh_role_actions(action, scope_tag, role_name);
CREATE INDEX mesh_user_roles_role ON mesh_user_roles(role_name, user_id);
CREATE INDEX mesh_audit_actor ON mesh_audit(user_id, id);
CREATE INDEX remote_host_bootstrap_lookup ON remote_host_bootstrap(trust_lookup);
CREATE UNIQUE INDEX mesh_nodes_dataplane_host ON mesh_nodes(dataplane_host) WHERE dataplane_host IS NOT NULL;
CREATE INDEX terminal_sessions_closed_exit_user
ON terminal_sessions(user_id, closed_at DESC, id DESC)
WHERE remote_host_id IS NULL AND closed_at IS NOT NULL AND exit_status IS NOT NULL;
CREATE INDEX api_action_audit_person_time
    ON api_action_audit(person_id, occurred_at DESC, id DESC);
CREATE INDEX api_read_audit_minute ON api_read_audit(minute);
CREATE UNIQUE INDEX login_rules_unique ON login_rules (
    COALESCE(subject, ''), account_kind, COALESCE(account, ''), COALESCE(host_id, X'FF')
);
CREATE INDEX login_rules_subject ON login_rules (subject);
CREATE INDEX mesh_ssh_certificates_person ON mesh_ssh_certificates (person, host);
CREATE INDEX mesh_node_applied_instance_revision
    ON mesh_node_applied(server_instance, revision, node_id);
CREATE INDEX sessions_login_sequence ON sessions(login_sequence, expires);
CREATE UNIQUE INDEX remote_certificate_recovery_completed_predecessor
    ON remote_certificate_recovery(host_id, predecessor_fingerprint)
    WHERE certificate_der IS NOT NULL;
CREATE INDEX remote_certificate_recovery_host_expiry
    ON remote_certificate_recovery(host_id, expires_at)
    WHERE certificate_der IS NULL;
CREATE INDEX host_activity_host_at ON host_activity(host_id, at);
CREATE UNIQUE INDEX remote_host_promotions_live
ON remote_host_promotions(host_id)
WHERE state IN ('open', 'elevating', 'installing', 'enrolled');
CREATE INDEX remote_host_promotions_tries ON remote_host_promotions(host_id, account, started_at);
CREATE INDEX remote_host_promotions_cleanup ON remote_host_promotions(host_id) WHERE cleanup IN ('uninstall', 'retire');
CREATE INDEX terminal_sessions_closed_at
ON terminal_sessions(closed_at)
WHERE closed_at IS NOT NULL;
CREATE INDEX mesh_grants_from ON mesh_grants(from_kind, from_value);
CREATE INDEX mesh_grants_to ON mesh_grants(to_kind, to_value);
CREATE INDEX remote_certificates_host ON remote_certificates(host_id, not_after);
CREATE INDEX remote_identity_rotation_schedule
    ON remote_identity_rotation(phase, last_completed_at, host_id);
CREATE INDEX mesh_dataplane_removed_recency
    ON mesh_dataplane_removed(removed_at DESC, host);
CREATE INDEX terminal_sessions_remote_host_seen
ON terminal_sessions(remote_host_id, last_seen);
CREATE INDEX people_cleanup_due ON people_login_cleanup(retry_at) WHERE report IS NULL;
CREATE UNIQUE INDEX action_audit_counted
    ON action_audit(actor, actor_id, minute, surface, action_id, COALESCE(target_id, ''), state, result)
    WHERE minute IS NOT NULL;
CREATE INDEX action_audit_time ON action_audit(occurred_at);
CREATE INDEX action_audit_reads ON action_audit(minute) WHERE minute IS NOT NULL AND state <> 'denied';
CREATE INDEX credential_proxy_grants_program ON credential_proxy_grants (program_node)
    WHERE approved_at IS NOT NULL AND revoked_at IS NULL;
CREATE INDEX sessions_native_console ON sessions(user_id,login_sequence) WHERE native_console=1;
CREATE INDEX node_ends_due ON node_ends(due_at);
CREATE INDEX sessions_native_host ON sessions(host_id) WHERE host_id IS NOT NULL;
CREATE INDEX node_authorizations_hash ON node_authorizations(session_hash);
CREATE INDEX node_authorizations_person_host ON node_authorizations(person, host);
CREATE INDEX api_join_receipts_prune ON api_join_receipts(accepted_at, key_id, request_id);
CREATE INDEX api_join_networks_prune ON api_join_networks(last_seen, key_id, network);
CREATE INDEX api_join_inbox_prune ON api_join_inbox(batch, key_id);
CREATE INDEX api_join_removals_unread ON api_join_removals(owner_id,generation DESC) WHERE seen_at IS NULL;
CREATE UNIQUE INDEX api_keys_public_id ON api_keys(id);
CREATE UNIQUE INDEX api_keys_inventory_order ON api_keys(inventory_order);
CREATE INDEX api_keys_user_inventory ON api_keys(user_id, inventory_order);
CREATE INDEX api_key_ended_user_inventory ON api_key_ended(user_id, inventory_order);
CREATE INDEX api_key_ended_retention ON api_key_ended(ended_at, inventory_order);
CREATE UNIQUE INDEX server_moves_one_open ON server_moves(state) WHERE state = 'open';
CREATE INDEX server_moves_started ON server_moves(started_at);
CREATE INDEX sessions_address ON sessions(address) WHERE address IS NOT NULL;
CREATE INDEX push_subscriptions_user ON push_subscriptions(user_id);
CREATE INDEX roster_joined_at ON roster_joined(joined_at);

CREATE TRIGGER ca_administrator_on_initial_owner
AFTER INSERT ON users WHEN NEW.owner = 1
BEGIN
    INSERT INTO ca_administrators(user_id, generation, active)
    VALUES(NEW.id, 1, 1);
END;
CREATE TRIGGER remote_hosts_retire_mesh AFTER UPDATE OF revoked_at ON remote_hosts
WHEN NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL
BEGIN
    SELECT RAISE(ABORT, 'Mesh revision exhausted') WHERE
        (SELECT revision FROM mesh_state WHERE singleton=1)=9223372036854775807 AND EXISTS
        (SELECT 1 FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.id)));
    INSERT OR IGNORE INTO mesh_dataplane_removed(host)
        VALUES(lower(substr(hex(NEW.id),1,8)||'-'||substr(hex(NEW.id),9,4)||'-'||
                     substr(hex(NEW.id),13,4)||'-'||substr(hex(NEW.id),17,4)||'-'||substr(hex(NEW.id),21,12)));
    DELETE FROM mesh_grants WHERE
        (from_kind='node' AND from_value IN
            (SELECT CAST(id AS TEXT) FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.id)))) OR
        (to_kind='node' AND to_value IN
            (SELECT CAST(id AS TEXT) FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.id))));
    UPDATE mesh_state SET revision=revision+1 WHERE singleton=1 AND EXISTS
        (SELECT 1 FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.id)));
    DELETE FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.id));
END;
CREATE TRIGGER canvas_receipt_insert AFTER INSERT ON canvas_receipts BEGIN
    UPDATE canvas_heads SET receipt_count = receipt_count + 1 WHERE account = NEW.account;
END;
CREATE TRIGGER canvas_receipt_delete AFTER DELETE ON canvas_receipts BEGIN
    UPDATE canvas_heads SET receipt_count = receipt_count - 1 WHERE account = OLD.account;
END;
CREATE TRIGGER canvas_receipt_account AFTER UPDATE OF account ON canvas_receipts WHEN OLD.account != NEW.account BEGIN
    UPDATE canvas_heads SET receipt_count = receipt_count - 1 WHERE account = OLD.account;
    UPDATE canvas_heads SET receipt_count = receipt_count + 1 WHERE account = NEW.account;
END;
CREATE TRIGGER mesh_node_rotation_seed AFTER INSERT ON mesh_nodes BEGIN
    INSERT INTO mesh_node_key_rotation(node_id) VALUES (NEW.id);
END;
CREATE TRIGGER remote_host_promotions_bound
BEFORE UPDATE OF attempt, host_id, person, method, account, from_uid, from_fingerprint,
    link_generation, started_at, expires_at, successor_fingerprint, successor_key
ON remote_host_promotions
WHEN NEW.attempt IS NOT OLD.attempt OR NEW.host_id IS NOT OLD.host_id
    OR NEW.person IS NOT OLD.person OR NEW.method IS NOT OLD.method
    OR NEW.account IS NOT OLD.account OR NEW.from_uid IS NOT OLD.from_uid
    OR NEW.from_fingerprint IS NOT OLD.from_fingerprint
    OR NEW.link_generation IS NOT OLD.link_generation
    OR NEW.started_at IS NOT OLD.started_at OR NEW.expires_at IS NOT OLD.expires_at
    OR (OLD.successor_fingerprint IS NOT NULL AND NEW.successor_fingerprint IS NOT OLD.successor_fingerprint)
    OR (OLD.successor_key IS NOT NULL AND NEW.successor_key IS NOT OLD.successor_key)
BEGIN
    SELECT RAISE(ABORT, 'promotion binding is write-once');
END;
CREATE TRIGGER remote_hosts_mode_write_once
BEFORE UPDATE OF mode, execution_uid ON remote_hosts
WHEN (NEW.mode IS NOT OLD.mode OR NEW.execution_uid IS NOT OLD.execution_uid)
    AND NOT (
        OLD.mode = 'rootless' AND NEW.mode = 'rootful' AND NEW.execution_uid = 0
        AND OLD.revoked_at IS NULL
        AND EXISTS (SELECT 1 FROM remote_host_promotions p
                    WHERE p.host_id = OLD.id AND p.state = 'enrolled'
                    AND p.from_uid = OLD.execution_uid)
    )
BEGIN
    SELECT RAISE(ABORT, 'remote host mode changes only through an enrolled promotion');
END;
CREATE TRIGGER remote_host_promotions_transaction_once
BEFORE UPDATE OF install_transaction ON remote_host_promotions
WHEN OLD.install_transaction IS NOT NULL AND NEW.install_transaction IS NOT OLD.install_transaction
BEGIN
    SELECT RAISE(ABORT, 'promotion install transaction is write-once');
END;
CREATE TRIGGER remote_host_promotions_forward
BEFORE UPDATE OF state ON remote_host_promotions
WHEN NEW.state IS NOT OLD.state AND NOT (
       (OLD.state = 'open' AND NEW.state IN ('elevating', 'failed', 'abandoned'))
    OR (OLD.state = 'elevating' AND NEW.state IN ('installing', 'wrong', 'failed', 'abandoned'))
    OR (OLD.state = 'installing' AND NEW.state IN ('enrolled', 'rolled_back', 'abandoned'))
    OR (OLD.state = 'enrolled' AND NEW.state IN ('handed_over', 'rolled_back', 'abandoned'))
)
BEGIN
    SELECT RAISE(ABORT, 'promotion state only moves forward');
END;
CREATE TRIGGER remote_login_cleanup_retire_mesh AFTER INSERT ON remote_login_cleanup
WHEN NEW.confirmed = 0
BEGIN
    SELECT RAISE(ABORT, 'Mesh revision exhausted') WHERE
        (SELECT revision FROM mesh_state WHERE singleton=1)=9223372036854775807 AND EXISTS
        (SELECT 1 FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.host_id)));
    INSERT OR IGNORE INTO mesh_dataplane_removed(host)
        VALUES(lower(substr(hex(NEW.host_id),1,8)||'-'||substr(hex(NEW.host_id),9,4)||'-'||
                     substr(hex(NEW.host_id),13,4)||'-'||substr(hex(NEW.host_id),17,4)||'-'||
                     substr(hex(NEW.host_id),21,12)));
    DELETE FROM mesh_grants WHERE
        (from_kind='node' AND from_value IN
            (SELECT CAST(id AS TEXT) FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.host_id)))) OR
        (to_kind='node' AND to_value IN
            (SELECT CAST(id AS TEXT) FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.host_id))));
    UPDATE mesh_state SET revision=revision+1 WHERE singleton=1 AND EXISTS
        (SELECT 1 FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.host_id)));
    DELETE FROM mesh_nodes WHERE replace(dataplane_host,'-','')=lower(hex(NEW.host_id));
END;
CREATE TRIGGER remote_certificates_successor_is_root_insert
BEFORE INSERT ON remote_certificates
WHEN NEW.role = 'successor' AND NEW.execution_uid IS NOT 0
BEGIN
    SELECT RAISE(ABORT, 'a successor certificate is for uid 0');
END;
CREATE TRIGGER remote_certificates_role_write_once
BEFORE UPDATE OF role, execution_uid ON remote_certificates
WHEN NEW.execution_uid IS NOT OLD.execution_uid
    OR (NEW.role IS NOT OLD.role AND NOT (OLD.role = 'successor' AND NEW.role = 'active'))
BEGIN
    SELECT RAISE(ABORT, 'certificate role and uid are write-once');
END;
CREATE TRIGGER remote_certificates_key_write_once
BEFORE UPDATE OF public_key, key_algorithm ON remote_certificates
WHEN NEW.public_key IS NOT OLD.public_key OR NEW.key_algorithm IS NOT OLD.key_algorithm
BEGIN
    SELECT RAISE(ABORT, 'certificate key and algorithm are write-once');
END;
CREATE TRIGGER remote_login_cleanup_on_retirement
AFTER UPDATE OF revoked_at ON remote_hosts
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
    INSERT INTO remote_login_cleanup(host_id, person_id, confirmed)
    VALUES (NEW.id, NEW.owner_id, NEW.mode = 'device')
    ON CONFLICT(host_id) DO UPDATE SET person_id=excluded.person_id, confirmed=excluded.confirmed;
END;
CREATE TRIGGER remote_certificates_key_matches_host_mode
BEFORE INSERT ON remote_certificates
WHEN (NEW.key_algorithm = 'p256') IS NOT
    COALESCE((SELECT h.mode = 'device' FROM remote_hosts h WHERE h.id = NEW.host_id), 0)
BEGIN
    SELECT RAISE(ABORT, 'a device holds a P-256 key and no other host does');
END;
CREATE TRIGGER mesh_dataplane_removed_timestamp AFTER INSERT ON mesh_dataplane_removed
WHEN NEW.removed_at = 0
BEGIN
    UPDATE mesh_dataplane_removed
    SET removed_at = MAX(
        CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER),
        COALESCE((SELECT MAX(removed_at) + 1 FROM mesh_dataplane_removed
                  WHERE host != NEW.host), 1)
    )
    WHERE host = NEW.host;
END;
CREATE TRIGGER api_keys_assign_inventory
AFTER INSERT ON api_keys
WHEN NEW.id IS NULL OR NEW.inventory_order IS NULL
BEGIN
    UPDATE api_key_inventory_sequence SET value = value + 1 WHERE singleton = 1;
    UPDATE api_keys
    SET id = COALESCE(NEW.id, lower(hex(randomblob(32)))),
        inventory_order = COALESCE(
            NEW.inventory_order,
            (SELECT value FROM api_key_inventory_sequence WHERE singleton = 1)
        )
    WHERE rowid = NEW.rowid;
END;
CREATE TRIGGER server_agent_mark_bumps_mesh_revision
AFTER UPDATE OF server_agent_host_id ON server_settings
WHEN OLD.server_agent_host_id IS NOT NEW.server_agent_host_id
BEGIN
    SELECT RAISE(ABORT, 'Mesh revision exhausted') WHERE
        (SELECT revision FROM mesh_state WHERE singleton=1)=9223372036854775807;
    UPDATE mesh_state SET revision=revision+1 WHERE singleton=1;
END;
