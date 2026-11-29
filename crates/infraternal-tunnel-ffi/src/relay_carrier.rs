//! Let the platform open an HTTPS relay carrier while Rust owns mutual TLS.

use crate::{TunnelError, https_carrier::CiphertextPipe};
use infraternal_mesh_node::relay_list::STREAM_PATH;
use infraternal_plugin_relay::stream::{Carrier, OpenCarrier};
use std::{io, sync::Arc};
use tokio::sync::watch;

/// Open the relay WebSocket with the operating system's HTTPS trust.
#[uniffi::export(with_foreign)]
pub trait DeviceRelayWebSocket: Send + Sync {
    /// Start pumping the carrier through the platform connection and return at once.
    /// # Errors
    /// The platform could not start the connection.
    fn open_relay_socket(&self, carrier: Arc<RelayHttpsCarrier>) -> Result<(), TunnelError>;
}

/// The two bounded byte lanes between a platform WebSocket and inner relay TLS.
#[derive(uniffi::Object)]
pub struct RelayHttpsCarrier {
    /// The enrolled HTTPS origin, with the relay route and WebSocket scheme.
    url: String,
    /// Data for both halves of the TLS stream.
    pipe: CiphertextPipe,
    /// Release the platform pumps when either half ends.
    closed: watch::Sender<bool>,
}

/// Open a fresh byte stream for every relay dial, on this enrollment's public origin.
/// # Errors
/// The enrollment does not have an HTTPS origin.
pub(crate) fn opener(
    origin: &str,
    platform: Arc<dyn DeviceRelayWebSocket>,
) -> Result<OpenCarrier, TunnelError> {
    let endpoint = origin.strip_prefix("https://").ok_or(TunnelError::Join)?;
    let url = format!("wss://{}{STREAM_PATH}", endpoint.trim_end_matches('/'));
    Ok(Arc::new(move || {
        let (pipe, stream) = CiphertextPipe::pair();
        let carrier = Arc::new(RelayHttpsCarrier {
            url: url.clone(),
            pipe,
            closed: watch::channel(false).0,
        });
        let opened = platform
            .open_relay_socket(carrier)
            .map_err(|_| io::ErrorKind::NotConnected);
        Box::pin(async move {
            opened?;
            Ok(Box::new(stream) as Box<dyn Carrier>)
        })
    }))
}

#[uniffi::export]
impl RelayHttpsCarrier {
    /// Return the WebSocket address already bound to the enrollment's public origin.
    pub fn websocket_url(&self) -> String {
        self.url.clone()
    }

    /// Read the next bounded message. Empty bytes end the platform's send pump.
    /// # Errors
    /// The ciphertext pipe failed before it closed.
    pub async fn take_ciphertext(&self) -> Result<Vec<u8>, TunnelError> {
        tokio::select! {
            biased;
            () = self.wait_for_end() => Ok(Vec::new()),
            result = self.pipe.take() => result,
        }
    }

    /// Deliver one binary WebSocket message, with backpressure when TLS is busy.
    /// # Errors
    /// The message is too large or the pipe has closed.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "The platform passes ownership of its binary message."
    )]
    pub async fn receive_ciphertext(&self, bytes: Vec<u8>) -> Result<(), TunnelError> {
        tokio::select! {
            biased;
            () = self.wait_for_end() => Err(TunnelError::Network),
            result = self.pipe.receive(&bytes) => result,
        }
    }

    /// Deliver end of input once the WebSocket has drained.
    pub async fn end_input(&self) {
        self.pipe.end_input().await;
    }

    /// Let both pumps wind down. The incoming pump delivers EOF to TLS.
    pub fn close(&self) {
        self.closed.send_replace(true);
    }

    /// Hold the platform socket until its send pump closes.
    pub async fn wait_for_end(&self) {
        let _ = self.closed.subscribe().wait_for(|closed| *closed).await;
    }
}
