//! The system server's host firewall boot unit: one renderer for the install and for `up` (#1063).
//!
//! `server init --system` writes `/etc/systemd/system/infraternal-firewall.service`, which runs
//! `__host-firewall-apply` before the network comes up. That one command loads both the server's
//! and the infraternal agent's saved policies. When `infraternal up` adds the server's own
//! device, it must tell the server's unit apart from a unit someone else wrote. It does that
//! by comparing the file byte for byte with what this renderer gives for the system command's
//! copy, so the two sides can never disagree about what the unit looks like.

use infraternal_plugin_mesh::host_firewall::HOST_FIREWALL_UNIT_MARKER;

/// The unit text that runs `program __host-firewall-apply`, or `None` when `program` holds a
/// control character, which no unit line can carry.
///
/// `program` goes in double quotes, with `\` and `"` escaped as systemd reads them, so a path
/// with spaces stays one word. The first line is [`HOST_FIREWALL_UNIT_MARKER`], which marks the
/// unit as one an install of ours may replace.
pub(crate) fn server_unit(program: &str) -> Option<String> {
    if program.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let quoted = format!("\"{}\"", program.replace('\\', "\\\\").replace('"', "\\\""));
    Some(format!(
        "{HOST_FIREWALL_UNIT_MARKER}\n[Unit]\nDescription=infraternal host input firewall\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target\nWants=network-pre.target\n\n[Service]\nType=oneshot\nExecStart={quoted} __host-firewall-apply\nRemainAfterExit=yes\n\n[Install]\nWantedBy=network-pre.target\n"
    ))
}

/// The renderer's exact text, so a change to it is a deliberate one.
#[cfg(test)]
mod tests {
    use super::*;

    /// The release copy's unit: marker first, one quoted `ExecStart`, the apply argument.
    #[test]
    fn the_release_copy_unit_is_exact() {
        assert_eq!(
            server_unit("/usr/local/lib/infraternal/infraternal").as_deref(),
            Some(
                "# Managed by infraternal: host-firewall/v1\n[Unit]\nDescription=infraternal host input firewall\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target\nWants=network-pre.target\n\n[Service]\nType=oneshot\nExecStart=\"/usr/local/lib/infraternal/infraternal\" __host-firewall-apply\nRemainAfterExit=yes\n\n[Install]\nWantedBy=network-pre.target\n"
            )
        );
    }

    /// A path with a quote, a backslash or a space stays one word; a newline can't be written.
    #[test]
    fn odd_paths_are_quoted_or_refused() {
        let unit = server_unit("/opt/a b/\"x\\y").unwrap_or_default();
        assert!(unit.contains("ExecStart=\"/opt/a b/\\\"x\\\\y\" __host-firewall-apply\n"));
        assert_eq!(server_unit("/opt/a\nb"), None);
    }
}
