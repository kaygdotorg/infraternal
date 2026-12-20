//! Verify generic discovery and control on the real socket when no Mesh code is compiled [198].
//!
//! This module builds whenever the mesh is off, also with the other plugin features on (the
//! server's no-mesh lint and test set has ssh, release, remote, canvas and secrets). So it checks
//! that no mesh plugin is listed, and that a build with no plugin feature at all lists none.
use super::*;

/// Feature free socket discovers no plugins and keeps pong.
#[tokio::test]
async fn feature_free_socket_discovers_no_plugins_and_keeps_pong() {
    let (f, address, server) = socket_fixture().await;
    let cookie = format!("__Host-infraternal-session-0-1={}", f.session);
    let (mut socket, _) = connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Hello {
            version: 1,
            caps: 0,
            client_info: "feature-free",
        },
    )
    .await;
    read_welcome(&mut socket).await;
    client_ws_send(
        &mut socket,
        0,
        &Frame::Call {
            call_id: 1,
            action_id: "plugins.list",
            input_json: b"{}",
        },
    )
    .await;
    let wire = read_client_frame(&mut socket).await;
    let Frame::Result {
        call_id: 1,
        ok: true,
        json,
    } = decode_muxed_frame(&wire).unwrap().frame
    else {
        panic!("generic discovery was not available");
    };
    let inventory: Value = serde_json::from_slice(json).unwrap();
    let ids: Vec<&str> = inventory["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|plugin| plugin["descriptor"]["id"].as_str().unwrap())
        .collect();
    assert!(
        !ids.contains(&"mesh"),
        "a build without the mesh listed the mesh plugin: {ids:?}"
    );
    #[cfg(not(any(
        feature = "ssh",
        feature = "release",
        feature = "remote",
        feature = "canvas",
        feature = "secrets"
    )))]
    assert_eq!(ids, Vec::<&str>::new());
    assert_eq!(inventory["actions"].as_array().unwrap().len(), 2);
    client_ws_send(
        &mut socket,
        0,
        &Frame::Ping {
            nonce: 6,
            sent_us: 0,
        },
    )
    .await;
    let wire = read_client_frame(&mut socket).await;
    assert!(matches!(
        decode_muxed_frame(&wire).unwrap().frame,
        Frame::Pong { nonce: 6, .. }
    ));
    println!(
        "feature_free_plugin_inventory plugins={} shared_socket_pong=true",
        ids.len()
    );
    server.abort();
}
