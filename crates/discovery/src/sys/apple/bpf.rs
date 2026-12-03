//! The frames of one protocol of Ethernet, by the packet filter devices of the system: one
//! device for each interface, which only root may open. A frame is read and written whole
//! there, with its Ethernet header.
// The devices are set up by calls that only take raw pointers.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tracing::warn;

use crate::Mac;
use crate::links::Link;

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

/// An instruction of a filter, as the kernel takes it.
#[repr(C)]
#[derive(Clone, Copy)]
struct Instruction {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// A filter, as the kernel takes it.
#[repr(C)]
struct Program {
    length: u32,
    instructions: *const Instruction,
}

// The requests of a device, as <net/bpf.h> numbers them.
const BIOCGBLEN: libc::c_ulong = 0x4004_4266;
const BIOCSETF: libc::c_ulong = 0x8010_4267;
const BIOCSETIF: libc::c_ulong = 0x8020_426c;
const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270;
const BIOCSHDRCMPLT: libc::c_ulong = 0x8004_4275;
const BIOCSSEESENT: libc::c_ulong = 0x8004_4277;

// The requests that tell an interface to take, or no longer take, the frames of a group.
const SIOCADDMULTI: libc::c_ulong = 0x8020_6931;
const SIOCDELMULTI: libc::c_ulong = 0x8020_6932;

const ETHERNET_HEADER: u32 = 14;

/// The filter of a device, of one that sees a frame from what follows its Ethernet header:
/// the frames of the protocol alone, with every place the filter reads moved past the header.
fn whole_frame(protocol: u16, program: &[(u16, u8, u8, u32)]) -> Vec<Instruction> {
    // The frame's protocol: one of another is dropped by the third instruction.
    let mut all = vec![
        Instruction {
            code: 0x28,
            jt: 0,
            jf: 0,
            k: 12,
        },
        Instruction {
            code: 0x15,
            jt: 1,
            jf: 0,
            k: u32::from(protocol),
        },
        Instruction {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    if program.is_empty() {
        all.push(Instruction {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0xffff,
        });
    }
    all.extend(program.iter().map(|&(code, jt, jf, k)| {
        // What loads from the frame, at a place, at one after a register, or a header's
        // length: not what loads a number.
        let loads = matches!(code & 0x07, 0 | 1) && matches!(code & 0xe0, 0x20 | 0x40 | 0xa0);
        Instruction {
            code,
            jt,
            jf,
            k: if loads { k + ETHERNET_HEADER } else { k },
        }
    }));
    all
}

fn request<T>(device: &File, request: libc::c_ulong, value: &mut T) -> io::Result<()> {
    // SAFETY: each request is made with a value of the type the kernel reads or writes for
    // it, which lives past the call.
    let result = unsafe { libc::ioctl(device.as_raw_fd(), request, std::ptr::from_mut(value)) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Tells an interface to take the frames of a group's MAC, or to take them no longer.
fn multicast(request: libc::c_ulong, name: &str, group: Mac) -> io::Result<()> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    // The request, as the system takes it: the interface's name, then an address of no
    // family, which is the MAC itself.
    let mut interface = [0u8; 32];
    let bytes = name.as_bytes();
    if bytes.len() >= 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no such interface",
        ));
    }
    interface[..bytes.len()].copy_from_slice(bytes);
    interface[16] = 16;
    interface[17] = libc::AF_UNSPEC as u8;
    interface[18..24].copy_from_slice(&group.bytes());
    // SAFETY: the request is as long as the system reads for it, and lives past the call.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), request, interface.as_mut_ptr()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens a device that no program has: the first of them that is free.
fn free_device() -> io::Result<File> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the system has no packet filter");
    for number in 0..256 {
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(format!("/dev/bpf{number}"));
        match opened {
            Ok(device) => return Ok(device),
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

/// A device on one interface.
struct Device {
    name: String,
    file: AsyncFd<File>,
    mac: Mac,
    /// How many bytes the kernel gives at once: a read must ask for as many.
    buffer: usize,
    reader: AbortHandle,
    /// Whether its reader stopped on an error, as when its interface went away: it is then
    /// attached again at the next follow, though the interface keeps its index and MAC.
    dead: AtomicBool,
}

fn attach(name: &str, filter: &[Instruction]) -> io::Result<(AsyncFd<File>, usize)> {
    // Each step with its name, as the system says no more of a refusal than a number.
    let step = |what: &'static str| {
        move |error: io::Error| io::Error::new(error.kind(), format!("{what}: {error}"))
    };
    let device = free_device().map_err(step("opening a device"))?;
    let mut interface = [0u8; 32];
    let bytes = name.as_bytes();
    if bytes.len() >= 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no such interface",
        ));
    }
    interface[..bytes.len()].copy_from_slice(bytes);
    let mut buffer: libc::c_uint = 0;
    request(&device, BIOCGBLEN, &mut buffer).map_err(step("asking the buffer's length"))?;
    request(&device, BIOCSETIF, &mut interface).map_err(step("choosing the interface"))?;
    let mut on: libc::c_uint = 1;
    // Each frame as it comes, and not when the buffer is full.
    request(&device, BIOCIMMEDIATE, &mut on).map_err(step("asking each frame at once"))?;
    // The frames sent are written whole, with the MAC they leave from.
    request(&device, BIOCSHDRCMPLT, &mut on).map_err(step("writing whole headers"))?;
    let mut off: libc::c_uint = 0;
    // Not what this machine sent itself.
    request(&device, BIOCSSEESENT, &mut off).map_err(step("leaving out what is sent"))?;
    let mut program = Program {
        length: filter.len() as u32,
        instructions: filter.as_ptr(),
    };
    request(&device, BIOCSETF, &mut program).map_err(step("setting the filter"))?;
    // Watched for what there is to read alone: a device is never waited on to write.
    // SAFETY: the file is open, and stays so, with the same descriptor, for as long as
    // what watches it has it.
    let watched = unsafe { AsyncFd::register_with_interest(device, Interest::READABLE) }
        .map_err(|error| step("watching the device")(io::Error::from(error)))?;
    Ok((watched, buffer as usize))
}

/// The frames of what a device gave at once: each after a header that tells its length, and
/// where the next starts.
fn frames(mut buffer: &[u8], index: u32, own: Mac) -> Vec<Frame> {
    let mut found = Vec::new();
    while let Some(header) = buffer.first_chunk::<18>() {
        let captured = u32::from_ne_bytes([header[8], header[9], header[10], header[11]]) as usize;
        let header_length = usize::from(u16::from_ne_bytes([header[16], header[17]]));
        let Some(frame) = buffer.get(header_length..header_length + captured) else {
            break;
        };
        if let Some((ethernet, data)) = frame.split_first_chunk::<14>() {
            let to = Mac::new([
                ethernet[0],
                ethernet[1],
                ethernet[2],
                ethernet[3],
                ethernet[4],
                ethernet[5],
            ]);
            let from = Mac::new([
                ethernet[6],
                ethernet[7],
                ethernet[8],
                ethernet[9],
                ethernet[10],
                ethernet[11],
            ]);
            if from != own {
                found.push(Frame {
                    data: data.to_vec(),
                    index,
                    from,
                    to_us: to == own,
                });
            }
        }
        // Only the kernel writes these headers, and its header length is never below 18, so
        // each record moves on; every slice above is taken with get, so none panics.
        let next = (header_length + captured).div_ceil(4) * 4;
        buffer = buffer.get(next..).unwrap_or_default();
    }
    found
}

/// The frames of one protocol of Ethernet, on the interfaces it is told to follow.
pub struct PacketSocket {
    protocol: u16,
    filter: Vec<Instruction>,
    devices: Mutex<HashMap<u32, Arc<Device>>>,
    /// The groups it had interfaces take the frames of, to give each up at its end.
    groups: Mutex<Vec<(String, Mac)>>,
    heard: mpsc::Sender<Frame>,
    frames: tokio::sync::Mutex<mpsc::Receiver<Frame>>,
}

impl PacketSocket {
    /// Makes ready for the frames of one protocol of Ethernet. It fails when this program may
    /// not open a device: only root may.
    pub fn open(protocol: u16) -> io::Result<Self> {
        Self::open_filtered(protocol, &[])
    }

    /// The same, of those frames a filter lets by: a classic BPF program, written for a
    /// frame as it is after its Ethernet header.
    pub fn open_filtered(protocol: u16, program: &[(u16, u8, u8, u32)]) -> io::Result<Self> {
        // Whether a device can be had, told now and not at the first interface.
        drop(free_device()?);
        let (heard, frames) = mpsc::channel(256);
        Ok(Self {
            protocol,
            filter: whole_frame(protocol, program),
            devices: Mutex::new(HashMap::new()),
            groups: Mutex::new(Vec::new()),
            heard,
            frames: tokio::sync::Mutex::new(frames),
        })
    }

    /// Takes the frames of these interfaces from now on, and of no other. It returns the
    /// interfaces it can't take them of, each with why.
    pub fn follow(&self, links: &[Link]) -> Vec<(String, io::Error)> {
        let mut failed = Vec::new();
        let Ok(mut devices) = self.devices.lock() else {
            return failed;
        };
        // The interfaces whose reader died: the groups they took are taken again.
        let mut revived = Vec::new();
        devices.retain(|index, device| {
            let dead = device.dead.load(Ordering::Relaxed);
            let stays = !dead
                && links
                    .iter()
                    .any(|link| link.index == *index && link.mac == device.mac);
            if dead {
                revived.push(device.name.clone());
            }
            if !stays {
                device.reader.abort();
            }
            stays
        });
        for link in links {
            if devices.contains_key(&link.index) {
                continue;
            }
            let (file, buffer) = match attach(link.interface.name(), &self.filter) {
                Ok(attached) => attached,
                Err(error) => {
                    failed.push((link.interface.name().to_string(), error));
                    continue;
                }
            };
            let (index, mac, heard) = (link.index, link.mac, self.heard.clone());
            // The reader is given the device once it is in the map: it starts by waiting.
            let (ready, wait) = tokio::sync::oneshot::channel::<Arc<Device>>();
            let reader = tokio::spawn(async move {
                let Ok(device) = wait.await else { return };
                let mut bytes = vec![0u8; device.buffer.max(4096)];
                loop {
                    let read = device
                        .file
                        .async_io(Interest::READABLE, |file| {
                            nix::unistd::read(file.as_fd(), &mut bytes).map_err(io::Error::from)
                        })
                        .await;
                    let length = match read {
                        Ok(length) => length,
                        Err(error) => {
                            warn!(%error, interface = %device.name, "discovery: reading a packet filter device failed: it is attached again at the next look at the interfaces");
                            device.dead.store(true, Ordering::Relaxed);
                            return;
                        }
                    };
                    for frame in frames(&bytes[..length], index, mac) {
                        if heard.send(frame).await.is_err() {
                            return;
                        }
                    }
                }
            });
            let device = Arc::new(Device {
                name: link.interface.name().to_string(),
                file,
                mac,
                buffer,
                reader: reader.abort_handle(),
                dead: AtomicBool::new(false),
            });
            let _ = ready.send(Arc::clone(&device));
            if revived.contains(&device.name)
                && let Ok(groups) = self.groups.lock()
            {
                for (name, group) in groups.iter().filter(|(name, _)| *name == device.name) {
                    let _ = multicast(SIOCADDMULTI, name, *group);
                }
            }
            devices.insert(link.index, device);
        }
        failed
    }

    /// Takes the frames sent to the group's MAC on the interface of that index too: the
    /// interface is told to let them in, until this socket ends.
    pub fn join(&self, group: Mac, index: u32) -> io::Result<()> {
        let name = self
            .devices
            .lock()
            .ok()
            .and_then(|devices| devices.get(&index).map(|device| device.name.clone()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such interface"))?;
        multicast(SIOCADDMULTI, &name, group)?;
        if let Ok(mut groups) = self.groups.lock() {
            groups.push((name, group));
        }
        Ok(())
    }

    /// Waits for the next frame of another host.
    pub async fn receive(&self) -> io::Result<Frame> {
        match self.frames.lock().await.recv().await {
            Some(frame) => Ok(frame),
            None => std::future::pending().await,
        }
    }

    /// Sends a frame to the MAC `to`, by the interface of that index.
    pub async fn send(&self, data: &[u8], index: u32, to: Mac) -> io::Result<()> {
        let device = self
            .devices
            .lock()
            .ok()
            .and_then(|devices| devices.get(&index).cloned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such interface"))?;
        let mut frame = Vec::with_capacity(14 + data.len());
        frame.extend_from_slice(&to.bytes());
        frame.extend_from_slice(&device.mac.bytes());
        frame.extend_from_slice(&self.protocol.to_be_bytes());
        frame.extend_from_slice(data);
        // A device takes a frame at once, or says it can't: there is no waiting for it.
        nix::unistd::write(device.file.get_ref().as_fd(), &frame)
            .map(|_| ())
            .map_err(io::Error::from)
    }
}

impl Drop for PacketSocket {
    fn drop(&mut self) {
        // What an interface was told to let in stays so until it is told otherwise.
        if let Ok(groups) = self.groups.lock() {
            for (name, group) in groups.iter() {
                let _ = multicast(SIOCDELMULTI, name, *group);
            }
        }
        if let Ok(devices) = self.devices.lock() {
            for device in devices.values() {
                device.reader.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn captured(frame: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 8];
        bytes.extend_from_slice(&(frame.len() as u32).to_ne_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_ne_bytes());
        bytes.extend_from_slice(&18u16.to_ne_bytes());
        bytes.extend_from_slice(frame);
        bytes.resize(bytes.len().div_ceil(4) * 4, 0);
        bytes
    }

    fn frame(to: [u8; 6], from: [u8; 6], data: &[u8]) -> Vec<u8> {
        let mut bytes = to.to_vec();
        bytes.extend_from_slice(&from);
        bytes.extend_from_slice(&[0x08, 0x06]);
        bytes.extend_from_slice(data);
        bytes
    }

    #[test]
    fn what_a_device_gives_at_once_is_read_frame_by_frame() {
        let own = Mac::new([2, 0, 0, 0, 0, 1]);
        let peer = [2, 0, 0, 0, 0, 9];
        let mut buffer = captured(&frame([0xff; 6], peer, &[1, 2, 3]));
        buffer.extend(captured(&frame(own.bytes(), peer, &[4, 5, 6, 7, 8])));
        buffer.extend(captured(&frame([0xff; 6], own.bytes(), &[9])));
        let found = frames(&buffer, 7, own);
        assert_eq!(found.len(), 2, "not the one this machine sent");
        assert_eq!(
            (found[0].data.as_slice(), found[0].to_us),
            ([1, 2, 3].as_slice(), false)
        );
        assert_eq!(
            (found[1].data.as_slice(), found[1].to_us),
            ([4, 5, 6, 7, 8].as_slice(), true)
        );
        assert_eq!(found[1].from, Mac::new(peer));
        assert_eq!(
            frames(&buffer[..buffer.len() - 9], 7, own).len(),
            2,
            "cut short"
        );
        assert_eq!(frames(&buffer[..30], 7, own).len(), 0);
    }

    #[test]
    fn a_filter_reads_past_the_ethernet_header() {
        let all = whole_frame(0x0800, &crate::wire::dhcp::FILTER_V4);
        let moved: Vec<(u16, u32)> = all.iter().map(|i| (i.code, i.k)).collect();
        assert_eq!(&moved[..3], &[(0x28, 12), (0x15, 0x0800), (0x06, 0)]);
        assert_eq!(moved[3], (0x30, 9 + 14), "a place in the frame");
        assert_eq!(moved[4], (0x15, 17), "a number is not moved");
        assert_eq!(
            moved[7],
            (0xb1, 14),
            "the length of the header at its place"
        );
        assert_eq!(moved[8], (0x48, 2 + 14), "a place after the register");
        assert_eq!(whole_frame(0x0806, &[]).len(), 4);
    }
}
