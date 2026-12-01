//! A packet socket, for every interface at once: the frames of one protocol of Ethernet, each
//! with the interface it came by and the MAC it came from, without the Ethernet header.
// The address of a frame to send is made from the system's own structure, which only an
// unsafe call takes.
#![allow(unsafe_code)]

use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::AsRawFd;

use nix::sys::socket::{LinkAddr, MsgFlags, SockaddrLike, recvmsg, sendmsg};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use crate::Mac;

/// The longest frame read: Ethernet's, without a jumbo frame, which nothing read here is.
const LONGEST: usize = 1514;

/// A frame received.
#[derive(Debug)]
pub struct Frame {
    /// What follows the Ethernet header.
    pub data: Vec<u8>,
    /// The index of the interface it came by.
    pub index: u32,
    /// The MAC it came from.
    pub from: Mac,
    /// It was sent to this machine alone: not to every host, or to a group.
    pub to_us: bool,
}

/// Held as tokio's UDP socket, which is how tokio watches a socket of datagrams of any kind: it
/// is read and written here with the system's calls, never with UDP's.
pub struct PacketSocket {
    socket: UdpSocket,
    /// The protocol of Ethernet it takes and sends, as 0x0806 for ARP.
    protocol: u16,
}

impl PacketSocket {
    /// Opens a socket for the frames of one protocol of Ethernet: it needs the capability
    /// CAP_NET_RAW, or root.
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

    /// Takes only the frames the filter lets by: a classic BPF program, run by the kernel on
    /// each, which sees it from what follows the Ethernet header.
    pub fn filter(&self, program: &[(u16, u8, u8, u32)]) -> io::Result<()> {
        let filters: Vec<socket2::SockFilter> = program
            .iter()
            .map(|&(code, jt, jf, k)| socket2::SockFilter::new(code, jt, jf, k))
            .collect();
        socket2::SockRef::from(&self.socket).attach_filter(&filters)
    }

    /// Waits for the next frame of another host. What this machine sent itself, and what is
    /// not from an Ethernet MAC, is passed over.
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

    /// Sends a frame to the MAC `to`, by the interface of that index.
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

/// The address of a frame to send: an interface, a protocol and a MAC.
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
    // SAFETY: `raw` is a whole sockaddr_ll, of the family and the length said, and it lives
    // past the call, which copies it.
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
    if kind == libc::PACKET_OUTGOING {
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
