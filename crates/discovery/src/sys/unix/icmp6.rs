//! A raw ICMPv6 socket, for every interface at once: each packet tells the interface it came
//! by and its hop limit, and each one sent says the interface and the address it leaves from.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::fd::AsRawFd;

use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrIn6, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// The longest packet read: an Ethernet frame's, which every message the discovery reads fits.
const LONGEST: usize = 1500;

/// An ICMPv6 message received.
#[derive(Debug)]
pub struct Packet {
    /// From its type on.
    pub data: Vec<u8>,
    pub from: Ipv6Addr,
    /// The index of the interface it came by.
    pub index: u32,
    pub hop_limit: u8,
}

/// Held as tokio's UDP socket, which is how tokio watches a socket of datagrams of any kind: it
/// is read and written here with the system's calls, never with UDP's.
pub struct Icmp6Socket {
    socket: UdpSocket,
    /// Whether it sends any message: one opened without the right to a raw socket sends
    /// pings alone, and still hears everything.
    raw: bool,
}

impl Icmp6Socket {
    /// Opens the socket: it needs the capability CAP_NET_RAW, or root.
    pub fn open() -> io::Result<Self> {
        let (socket, raw) = match Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)) {
            Ok(socket) => (socket, true),
            // macOS gives anyone a socket for pings, which hears every ICMPv6 message.
            #[cfg(target_vendor = "apple")]
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => (
                Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6))?,
                false,
            ),
            Err(error) => return Err(error),
        };
        socket.set_nonblocking(true)?;
        // A neighbor discovery message is only taken with a hop limit of 255.
        socket.set_unicast_hops_v6(255)?;
        socket.set_multicast_hops_v6(255)?;
        // Not what this machine sends to a group it is in.
        socket.set_multicast_loop_v6(false)?;
        setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
        socket.set_recv_hoplimit_v6(true)?;
        Ok(Self {
            socket: UdpSocket::from_std(socket.into())?,
            raw,
        })
    }

    /// Hears the messages to `group` on the interface of that index, as the routers' group,
    /// where the hosts ask for the routers' advertisements.
    pub fn join(&self, group: Ipv6Addr, index: u32) -> io::Result<()> {
        self.socket.join_multicast_v6(&group, index)
    }

    /// No longer hears them.
    pub fn leave(&self, group: Ipv6Addr, index: u32) -> io::Result<()> {
        self.socket.leave_multicast_v6(&group, index)
    }

    /// Whether a neighbor solicitation can be sent: with a raw socket alone.
    pub fn can_solicit(&self) -> bool {
        self.raw
    }

    /// Waits for the next message. One the system gave without telling its interface or its
    /// hop limit is passed over.
    pub async fn receive(&self) -> io::Result<Packet> {
        loop {
            let packet = self
                .socket
                .async_io(Interest::READABLE, || receive(&self.socket))
                .await?;
            if let Some(packet) = packet {
                return Ok(packet);
            }
        }
    }

    /// Sends a message to `to`, by the interface of that index, from the address `from` of it.
    pub async fn send(
        &self,
        data: &[u8],
        to: Ipv6Addr,
        index: u32,
        from: Ipv6Addr,
    ) -> io::Result<()> {
        let to = SockaddrIn6::from(SocketAddrV6::new(to, 0, 0, index));
        let info = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: source(from, index),
            },
            ipi6_ifindex: index as _,
        };
        self.socket
            .async_io(Interest::WRITABLE, || {
                sendmsg(
                    self.socket.as_raw_fd(),
                    &[IoSlice::new(data)],
                    &[ControlMessage::Ipv6PacketInfo(&info)],
                    MsgFlags::empty(),
                    Some(&to),
                )?;
                Ok(())
            })
            .await
    }
}

/// The address a message leaves from, as the system takes it. macOS finds a link-local
/// address of its own only with the interface's index written inside it, in the two bytes
/// that are zero on the wire: without it a raw socket is told there is no route.
fn source(from: Ipv6Addr, index: u32) -> [u8; 16] {
    let mut bytes = from.octets();
    if cfg!(target_vendor = "apple") && from.is_unicast_link_local() {
        let inside = u16::try_from(index).unwrap_or(0).to_be_bytes();
        bytes[2..4].copy_from_slice(&inside);
    }
    bytes
}

fn receive(socket: &UdpSocket) -> io::Result<Option<Packet>> {
    let mut buffer = [0u8; LONGEST];
    let mut control = nix::cmsg_space!(libc::in6_pktinfo, libc::c_int);
    let (length, from, index, hop_limit) = {
        let mut iov = [IoSliceMut::new(&mut buffer)];
        let message = recvmsg::<SockaddrIn6>(
            socket.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::empty(),
        )?;
        let (mut index, mut hop_limit) = (None, None);
        for control in message.cmsgs()? {
            match control {
                ControlMessageOwned::Ipv6PacketInfo(info) => index = Some(info.ipi6_ifindex),
                #[cfg(target_os = "linux")]
                ControlMessageOwned::Ipv6HopLimit(limit) => hop_limit = u8::try_from(limit).ok(),
                // Where the library doesn't read it: an integer, as the system writes one.
                ControlMessageOwned::Unknown(unknown)
                    if unknown.cmsg_header.cmsg_level == libc::IPPROTO_IPV6
                        && unknown.cmsg_header.cmsg_type == libc::IPV6_HOPLIMIT =>
                {
                    hop_limit = unknown
                        .data_bytes
                        .first_chunk::<4>()
                        .and_then(|bytes| u8::try_from(i32::from_ne_bytes(*bytes)).ok());
                }
                _ => {}
            }
        }
        (
            message.bytes,
            message.address.map(|a| a.ip()),
            index,
            hop_limit,
        )
    };
    let (Some(from), Some(index), Some(hop_limit)) = (from, index, hop_limit) else {
        return Ok(None);
    };
    Ok(Some(Packet {
        data: buffer[..length.min(LONGEST)].to_vec(),
        from,
        index,
        hop_limit,
    }))
}
