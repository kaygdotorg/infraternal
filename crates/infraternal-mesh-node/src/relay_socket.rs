//! Own the relay shim's receive-only reactor registration and write into a frame's spare bytes.
#![allow(unsafe_code)]

use bytes::{BufMut, BytesMut};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
};
use tokio::io::{Interest, unix::AsyncFd};

/// A loopback datagram socket whose only reactor interest is readability. Relay injection
/// sends directly and drops on congestion, so a writable event would only wake the runtime.
pub(super) struct ShimSocket(AsyncFd<UdpSocket>);

impl ShimSocket {
    /// Bind an ephemeral port and accept datagrams only from the engine port.
    pub(super) fn bind(engine_port: u16) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        socket.connect((Ipv4Addr::LOCALHOST, engine_port))?;
        // SAFETY: AsyncFd owns the socket, and this wrapper only borrows it. The socket
        // keeps the same open descriptor until AsyncFd deregisters it and drops it.
        unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }
            .map(Self)
            .map_err(|error| error.into_parts().1)
    }

    /// Return the loopback address advertised as this peer's endpoint.
    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    /// Wait for input before the caller allocates room for a relay frame.
    pub(super) async fn readable(&self) -> io::Result<()> {
        self.0.readable().await.map(|_| ())
    }

    /// Append one datagram after the relay header without initializing or copying its payload.
    pub(super) fn try_recv(&self, buffer: &mut BytesMut) -> io::Result<()> {
        let size = self.0.try_io(Interest::READABLE, |socket| {
            socket2::SockRef::from(socket).recv(buffer.spare_capacity_mut())
        })?;
        // SAFETY: recv initialized exactly this many bytes in the spare capacity.
        unsafe { buffer.advance_mut(size) };
        Ok(())
    }

    /// Attempt injection at once. The caller counts congestion as a dropped datagram.
    pub(super) fn try_send(&self, payload: &[u8]) -> io::Result<usize> {
        self.0.get_ref().send(payload)
    }
}
