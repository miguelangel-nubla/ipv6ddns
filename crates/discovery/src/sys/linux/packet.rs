//! A packet socket for all interfaces at once: Ethernet frames of one protocol, each with the
//! interface it arrived on and its source MAC, without the Ethernet header.
// The destination of a frame to send is built from the system's own structure, which only an unsafe
// call accepts.
#![allow(unsafe_code)]

use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::AsRawFd;

use nix::sys::socket::{LinkAddr, MsgFlags, SockaddrLike, bind, recvmsg, sendmsg};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use crate::Mac;

/// The longest frame read: a standard Ethernet frame, not a jumbo one, which nothing read here is.
const LONGEST: usize = 1514;

/// A frame received.
#[derive(Debug)]
pub struct Frame {
    /// What follows the Ethernet header.
    pub data: Vec<u8>,
    /// The index of the interface it arrived on.
    pub index: u32,
    /// The MAC it came from.
    pub from: Mac,
    /// It was sent to this machine only: not broadcast or multicast.
    pub to_us: bool,
}

/// Held as a tokio UDP socket, which is how tokio watches any datagram socket: it is read and
/// written here with the system's calls, never with UDP's.
pub struct PacketSocket {
    socket: UdpSocket,
    /// The Ethernet protocol it receives and sends, such as 0x0806 for ARP.
    protocol: u16,
}

impl PacketSocket {
    /// Opens a socket for one Ethernet protocol's frames: it needs CAP_NET_RAW, or root.
    pub fn open(protocol: u16) -> io::Result<Self> {
        let socket = Socket::new(
            Domain::PACKET,
            Type::DGRAM,
            Some(Protocol::from(i32::from(protocol.to_be()))),
        )?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket: UdpSocket::from_std(socket.into())?,
            protocol,
        })
    }

    /// Opens a socket for the frames of one Ethernet protocol that a filter passes: a classic BPF
    /// program the kernel runs on each frame, starting after the Ethernet header. The socket
    /// receives nothing until the filter is attached.
    pub fn open_filtered(protocol: u16, program: &[(u16, u8, u8, u32)]) -> io::Result<Self> {
        let socket = Socket::new(Domain::PACKET, Type::DGRAM, Some(Protocol::from(0)))?;
        socket.set_nonblocking(true)?;
        let filters: Vec<socket2::SockFilter> = program
            .iter()
            .map(|&(code, jt, jf, k)| socket2::SockFilter::new(code, jt, jf, k))
            .collect();
        socket.attach_filter(&filters)?;
        // All interfaces: index 0.
        bind(socket.as_raw_fd(), &address(0, protocol, Mac::new([0; 6]))?)?;
        Ok(Self {
            socket: UdpSocket::from_std(socket.into())?,
            protocol,
        })
    }

    /// Also receives frames sent to the group's MAC on the interface with that index.
    pub fn join(&self, group: Mac, index: u32) -> io::Result<()> {
        let mut address = [0u8; 8];
        address[..6].copy_from_slice(&group.bytes());
        let request = libc::packet_mreq {
            mr_ifindex: i32::try_from(index)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "no such interface"))?,
            mr_type: libc::PACKET_MR_MULTICAST as libc::c_ushort,
            mr_alen: 6,
            mr_address: address,
        };
        // SAFETY: the option value is a complete packet_mreq, of the stated length, which outlives
        // the call.
        let result = unsafe {
            libc::setsockopt(
                self.socket.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_ADD_MEMBERSHIP,
                (&raw const request).cast(),
                size_of::<libc::packet_mreq>() as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// It receives every interface's frames: there is nothing to follow.
    pub fn follow(&self, _: &[crate::links::Link]) -> Vec<(String, io::Error)> {
        Vec::new()
    }

    /// Waits for the next frame from another host. What this machine sent itself, and what doesn't
    /// come from an Ethernet MAC, is skipped.
    pub async fn receive(&self) -> io::Result<Frame> {
        loop {
            let frame = self
                .socket
                .async_io(Interest::READABLE, || receive(&self.socket))
                .await?;
            if let Some(frame) = frame {
                return Ok(frame);
            }
        }
    }

    /// Sends a frame to the MAC `to`, through the interface with that index.
    pub async fn send(&self, data: &[u8], index: u32, to: Mac) -> io::Result<()> {
        let to = address(index, self.protocol, to)?;
        self.socket
            .async_io(Interest::WRITABLE, || {
                sendmsg(
                    self.socket.as_raw_fd(),
                    &[IoSlice::new(data)],
                    &[],
                    MsgFlags::empty(),
                    Some(&to),
                )?;
                Ok(())
            })
            .await
    }
}

/// A frame's destination: an interface, a protocol and a MAC.
fn address(index: u32, protocol: u16, to: Mac) -> io::Result<LinkAddr> {
    let mut mac = [0u8; 8];
    mac[..6].copy_from_slice(&to.bytes());
    let raw = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as libc::c_ushort,
        sll_protocol: protocol.to_be(),
        sll_ifindex: i32::try_from(index)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "no such interface"))?,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: mac,
    };
    let length = libc::socklen_t::try_from(size_of::<libc::sockaddr_ll>()).ok();
    // SAFETY: `raw` is a complete sockaddr_ll, of the stated family and length, and it outlives the
    // call, which copies it.
    unsafe { LinkAddr::from_raw((&raw const raw).cast(), length) }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a link's address"))
}

fn receive(socket: &UdpSocket) -> io::Result<Option<Frame>> {
    let mut buffer = [0u8; LONGEST];
    let (length, from) = {
        let mut iov = [IoSliceMut::new(&mut buffer)];
        let message = recvmsg::<LinkAddr>(socket.as_raw_fd(), &mut iov, None, MsgFlags::empty())?;
        (message.bytes, message.address)
    };
    let Some(from) = from else {
        return Ok(None);
    };
    let kind = from.pkttype();
    // What this machine sent, and what was meant for another host: a frame received through the
    // interface's promiscuous mode, or from a VLAN no interface here is on. The kernel strips such
    // a frame's tag, marks it as for another host, and still delivers it to the interface it
    // arrived on: on a trunk port, every VLAN's frames would otherwise look like the interface's
    // own network, making another VLAN's DHCP server look like a rogue one on this one.
    if kind == libc::PACKET_OUTGOING || kind == libc::PACKET_OTHERHOST {
        return Ok(None);
    }
    let (Some(mac), Ok(index)) = (from.addr(), u32::try_from(from.ifindex())) else {
        return Ok(None);
    };
    Ok(Some(Frame {
        data: buffer[..length.min(LONGEST)].to_vec(),
        index,
        from: Mac::new(mac),
        to_us: kind == libc::PACKET_HOST,
    }))
}
