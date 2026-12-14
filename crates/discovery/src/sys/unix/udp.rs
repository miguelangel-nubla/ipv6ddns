//! A UDP socket for link protocols: each datagram received carries the interface it arrived on, and
//! each one sent names the interface it leaves by, whatever the routes say.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;

use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrIn, SockaddrIn6, SockaddrStorage,
    recvmsg, sendmsg, setsockopt, sockopt,
};
use socket2::{Domain, InterfaceIndexOrAddress, Protocol, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// The longest datagram read: mDNS's, the longest of these protocols.
const LONGEST: usize = 9000;

/// A datagram received.
#[derive(Debug)]
pub struct Datagram {
    pub data: Vec<u8>,
    pub from: SocketAddr,
    /// The index of the interface it arrived on.
    pub index: u32,
}

pub struct LinkUdp {
    socket: UdpSocket,
    v6: bool,
}

impl LinkUdp {
    /// Opens a socket at `at`, for its family only. A `shared` one shares its port with other
    /// programs, as mDNS does.
    pub fn open(at: SocketAddr, shared: bool) -> io::Result<Self> {
        let v6 = at.is_ipv6();
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        if shared {
            socket.set_reuse_address(true)?;
            socket.set_reuse_port(true)?;
        }
        if v6 {
            socket.set_only_v6(true)?;
            socket.set_multicast_loop_v6(false)?;
            setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
        } else {
            socket.set_multicast_loop_v4(false)?;
            setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?;
        }
        socket.bind(&at.into())?;
        Ok(Self {
            socket: UdpSocket::from_std(socket.into())?,
            v6,
        })
    }

    /// How many routers a sent datagram may cross, minus one: 1 stays on the link, and 255 shows
    /// the receiver it crossed none.
    pub fn hops(&self, hops: u32) -> io::Result<()> {
        let socket = SockRef::from(&self.socket);
        if self.v6 {
            socket.set_unicast_hops_v6(hops)?;
            socket.set_multicast_hops_v6(hops)
        } else {
            socket.set_ttl_v4(hops)?;
            socket.set_multicast_ttl_v4(hops)
        }
    }

    /// Whether what it sends to a group is also heard on this machine, by another program here,
    /// such as Home Assistant on the same machine.
    pub fn loop_back(&self, on: bool) -> io::Result<()> {
        let socket = SockRef::from(&self.socket);
        if self.v6 {
            socket.set_multicast_loop_v6(on)
        } else {
            socket.set_multicast_loop_v4(on)
        }
    }

    /// Joins the group on the interface with that index. Joining a group the socket is already in
    /// isn't a failure: a socket keeps its groups while its interface is down, so they are rejoined
    /// when a dropped link comes back.
    pub fn join(&self, group: IpAddr, index: u32) -> io::Result<()> {
        let socket = SockRef::from(&self.socket);
        let joined = match group {
            IpAddr::V6(group) => socket.join_multicast_v6(&group, index),
            IpAddr::V4(group) => {
                socket.join_multicast_v4_n(&group, &InterfaceIndexOrAddress::Index(index))
            }
        };
        match joined {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => Ok(()),
            joined => joined,
        }
    }

    /// Waits for the next datagram. One the system delivered without its interface is skipped.
    pub async fn receive(&self) -> io::Result<Datagram> {
        loop {
            let datagram = self
                .socket
                .async_io(Interest::READABLE, || receive(&self.socket))
                .await?;
            if let Some(datagram) = datagram {
                return Ok(datagram);
            }
        }
    }

    /// Sends a datagram to `to`, through the interface with that index.
    pub async fn send(&self, data: &[u8], to: SocketAddr, index: u32) -> io::Result<()> {
        let fd = self.socket.as_raw_fd();
        let iov = [IoSlice::new(data)];
        match to {
            SocketAddr::V6(to) => {
                let to = SockaddrIn6::from(SocketAddrV6::new(*to.ip(), to.port(), 0, index));
                let info = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: Ipv6Addr::UNSPECIFIED.octets(),
                    },
                    ipi6_ifindex: index as _,
                };
                self.socket
                    .async_io(Interest::WRITABLE, || {
                        let control = [ControlMessage::Ipv6PacketInfo(&info)];
                        sendmsg(fd, &iov, &control, MsgFlags::empty(), Some(&to))?;
                        Ok(())
                    })
                    .await
            }
            SocketAddr::V4(to) => {
                let to = SockaddrIn::from(to);
                let none = libc::in_addr { s_addr: 0 };
                let info = libc::in_pktinfo {
                    ipi_ifindex: index as _,
                    ipi_spec_dst: none,
                    ipi_addr: none,
                };
                self.socket
                    .async_io(Interest::WRITABLE, || {
                        let control = [ControlMessage::Ipv4PacketInfo(&info)];
                        sendmsg(fd, &iov, &control, MsgFlags::empty(), Some(&to))?;
                        Ok(())
                    })
                    .await
            }
        }
    }
}

fn receive(socket: &UdpSocket) -> io::Result<Option<Datagram>> {
    let mut buffer = [0u8; LONGEST];
    let mut control = nix::cmsg_space!(libc::in6_pktinfo);
    let (length, from, index) = {
        let mut iov = [IoSliceMut::new(&mut buffer)];
        let message = recvmsg::<SockaddrStorage>(
            socket.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::empty(),
        )?;
        let mut index = None;
        for control in message.cmsgs()? {
            match control {
                ControlMessageOwned::Ipv6PacketInfo(info) => index = Some(info.ipi6_ifindex),
                ControlMessageOwned::Ipv4PacketInfo(info) => {
                    // An integer of a different type on each system.
                    #[allow(clippy::unnecessary_cast)]
                    let of_this_system = info.ipi_ifindex as u32;
                    index = Some(of_this_system);
                }
                _ => {}
            }
        }
        let from = message.address.and_then(|address| {
            if let Some(v6) = address.as_sockaddr_in6() {
                Some(SocketAddr::new(IpAddr::V6(v6.ip()), v6.port()))
            } else {
                address
                    .as_sockaddr_in()
                    .map(|v4| SocketAddr::V4(SocketAddrV4::new(v4.ip(), v4.port())))
            }
        });
        (message.bytes, from, index)
    };
    let (Some(from), Some(index)) = (from, index) else {
        return Ok(None);
    };
    // Copied out, so a datagram waiting for the worker holds its own length, not the longest's.
    Ok(Some(Datagram {
        data: buffer[..length.min(LONGEST)].to_vec(),
        from,
        index,
    }))
}
