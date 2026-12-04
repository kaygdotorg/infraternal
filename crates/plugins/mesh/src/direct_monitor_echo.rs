//! Verify the data path with an ordinary echo inside the authenticated tunnel.

use infraternal_mesh_node::link_check::{MAGIC, reply, request};
use socket2::SockFilter;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};

/// An interface-bound socket that only receives this monitor's echo replies.
pub(crate) struct Echo(tokio::net::UdpSocket);

impl Echo {
    /// Keep checks in the mesh and filter unrelated replies before they can wake the reader.
    pub(crate) fn open() -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
        socket.bind_device(Some(crate::wireguard::INTERFACE.as_bytes()))?;
        socket.attach_filter(&[
            SockFilter::new(0xb1, 0, 0, 0), // X = IPv4 header length.
            SockFilter::new(0x48, 0, 0, 0), // ICMP type and code.
            SockFilter::new(0x15, 0, 3, 0), // Echo reply with no code.
            SockFilter::new(0x40, 0, 0, 8), // Echo payload begins after its header.
            SockFilter::new(0x15, 0, 1, u32::from_be_bytes(MAGIC)),
            SockFilter::new(0x06, 0, 0, 80),
            SockFilter::new(0x06, 0, 0, 0),
        ])?;
        socket.set_nonblocking(true)?;
        Ok(Self(tokio::net::UdpSocket::from_std(socket.into())?))
    }

    /// Send one echo request without waiting for a socket writer.
    pub(crate) fn send(&self, ip: Ipv4Addr, nonce: u64) -> io::Result<()> {
        SockRef::from(&self.0)
            .send_to(&request(nonce), &SocketAddr::from((ip, 0)).into())
            .map(|_| ())
    }

    /// Read a nonce from an echo reply addressed to this tunnel interface.
    pub(crate) async fn receive(&self) -> io::Result<(Ipv4Addr, u64)> {
        let mut packet = [0; 80];
        loop {
            let (length, source) = self.0.recv_from(&mut packet).await?;
            if let SocketAddr::V4(source) = source
                && let Some(nonce) = reply(&packet[..length])
            {
                return Ok((*source.ip(), nonce));
            }
        }
    }
}
