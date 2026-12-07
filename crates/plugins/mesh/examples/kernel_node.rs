//! Namespace-only Linux mesh fixture: one `GotaTun` node, the only engine (#260). The name is
//! kept for the scripts and tests that build it. Private keys stay in each process, and
//! stdin/stdout carry public configurations.
#[cfg(feature = "agent")]
/// Run one mesh node inside a disposable network namespace.
fn main() -> std::io::Result<()> {
    use infraternal_plugin_mesh::{
        dataplane::Chunk,
        firewall::{Backend, Firewall},
        node::Node,
        wireguard::Device,
    };
    use std::io::{BufRead, Write};
    // `--nf-tables` keeps the node's optional kernel guard on the iptables-nft frontend.
    let mut node = if std::env::args().any(|arg| arg == "--nf-tables") {
        Node::with_firewall(Firewall::for_node(Some(Backend::NfTables)))
    } else {
        Node::default()
    };
    let identity = node.up()?;
    if !Device::owned_tun()? {
        return Err(std::io::Error::other(
            "namespace proof did not start GotaTun",
        ));
    }
    let mut identity = serde_json::to_value(identity)?;
    identity["engine"] = "gotatun".into();
    println!("{identity}");
    std::io::stdout().flush()?;
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        match line.as_str() {
            "quit" => {
                node.down()?;
                println!("{{\"off\":true}}");
                break;
            }
            "stats" => println!(
                "{}",
                serde_json::to_string(&node.counters()?.values().collect::<Vec<_>>())?
            ),
            _ => {
                let chunk: Chunk = serde_json::from_str(&line)?;
                let started = std::time::Instant::now();
                let applied = node.chunk(chunk)?;
                println!(
                    "{{\"applied\":{applied},\"apply_us\":{}}}",
                    started.elapsed().as_micros()
                );
            }
        }
        std::io::stdout().flush()?;
    }
    Ok(())
}
#[cfg(not(feature = "agent"))]
/// Do nothing when the mesh agent feature is not enabled.
fn main() {}
