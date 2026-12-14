//! ICMPv6: echo, and the neighbor discovery of RFC 4861. The messages as a raw ICMPv6 socket
//! gives and takes them: from the type on, with the checksum left to the kernel. They are
//! read and written by etherparse: what is here says which of them the discovery takes.

use std::net::Ipv6Addr;
use std::time::Duration;

use etherparse::icmpv6::{NdpOptionSlice, NdpOptionsIterator, RouterAdvertisementPayloadSlice};
use etherparse::{IcmpEchoHeader, Icmpv6Header, Icmpv6Slice, Icmpv6Type};

use crate::Mac;
use crate::model::{Advertised, Network};

const OPTION_SOURCE_LINK_LAYER: u8 = 1;

/// The hop limit of every neighbor discovery message: one that passed a router has less, and
/// is no neighbor's.
pub const NEIGHBOR_HOP_LIMIT: u8 = 255;

/// What the discovery reads of ICMPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    EchoReply {
        id: u16,
        sequence: u16,
    },
    /// A host asks who has `target`. `source_mac` is its own MAC, when it tells.
    Solicitation {
        target: Ipv6Addr,
        source_mac: Option<Mac>,
    },
    /// A host says it has `target`. `target_mac` is its MAC, when it tells: an answer to a
    /// question sent to it alone may leave it out.
    Advertisement {
        target: Ipv6Addr,
        target_mac: Option<Mac>,
        /// It answers a solicitation: not said unasked.
        solicited: bool,
    },
    /// A router says which networks its link has. `source_mac` is its own MAC, when it tells.
    RouterAdvertisement {
        source_mac: Option<Mac>,
        /// How long it routes to anywhere, for the hosts of the link: zero, of one that
        /// routes to its own networks alone.
        router: Duration,
        /// The hosts get their addresses over DHCPv6.
        managed: bool,
        /// The hosts get the rest of their configuration, as their DNS, over DHCPv6.
        other: bool,
        /// The networks, each once, as it said them last: no more than [`PREFIXES_EACH`].
        prefixes: Vec<Advertised>,
    },
}

/// How many networks of one advertisement are read: one made up with more fills no more.
pub const PREFIXES_EACH: usize = 16;

/// A lifetime as an advertisement says it, in seconds: none, of one that never ends.
fn lifetime(seconds: u32) -> Option<Duration> {
    (seconds != u32::MAX).then(|| Duration::from_secs(u64::from(seconds)))
}

impl Message {
    /// Reads a message, if it is one of those and well formed. Anything else is none: other
    /// types, a message cut short, an option of length zero, a code that isn't zero.
    pub fn parse(packet: &[u8]) -> Option<Self> {
        let message = Icmpv6Slice::from_slice(packet).ok()?;
        if message.code_u8() != 0 {
            return None;
        }
        match message.icmp_type() {
            Icmpv6Type::EchoReply(echo) => Some(Self::EchoReply {
                id: echo.id,
                sequence: echo.seq,
            }),
            Icmpv6Type::NeighborSolicitation => {
                let (target, options) = message.payload().split_first_chunk::<16>()?;
                let target = Ipv6Addr::from(*target);
                if target.is_multicast() {
                    return None;
                }
                Some(Self::Solicitation {
                    target,
                    source_mac: link_layer_option(options, true)?,
                })
            }
            Icmpv6Type::NeighborAdvertisement(flags) => {
                let (target, options) = message.payload().split_first_chunk::<16>()?;
                let target = Ipv6Addr::from(*target);
                if target.is_multicast() {
                    return None;
                }
                Some(Self::Advertisement {
                    target,
                    target_mac: link_layer_option(options, false)?,
                    solicited: flags.solicited,
                })
            }
            Icmpv6Type::RouterAdvertisement(header) => {
                let payload =
                    RouterAdvertisementPayloadSlice::from_slice(message.payload()).ok()?;
                let options = payload.options();
                let mut prefixes: Vec<Advertised> = Vec::new();
                for option in NdpOptionsIterator::from_slice(options) {
                    let NdpOptionSlice::PrefixInformation(prefix) = option.ok()? else {
                        continue;
                    };
                    let address = Ipv6Addr::from(prefix.prefix());
                    // A link's own network and a group are no network of it to tell
                    // (RFC 4861, 6.3.4), and one of no bits is every address.
                    let Some(network) = Network::new(address, prefix.prefix_length())
                        .filter(|network| network.length() > 0)
                        .filter(|_| !address.is_unicast_link_local() && !address.is_multicast())
                    else {
                        continue;
                    };
                    let said = Advertised {
                        network,
                        on_link: prefix.on_link(),
                        autonomous: prefix.autonomous_address_configuration(),
                        valid: lifetime(prefix.valid_lifetime()),
                        preferred: lifetime(prefix.preferred_lifetime()),
                    };
                    match prefixes.iter().position(|p| p.network == network) {
                        Some(at) => prefixes[at] = said,
                        None if prefixes.len() < PREFIXES_EACH => prefixes.push(said),
                        None => {}
                    }
                }
                Some(Self::RouterAdvertisement {
                    source_mac: link_layer_option(options, true)?,
                    router: Duration::from_secs(u64::from(header.router_lifetime)),
                    managed: header.managed_address_config,
                    other: header.other_config,
                    prefixes,
                })
            }
            _ => None,
        }
    }
}

/// The MAC of the source's link-layer option among the options, or of the target's:
/// `Some(None)` without it, and `None` when the options are not well formed, which makes the
/// whole message none (RFC 4861, 6.1). An option that is no Ethernet address, or a group's,
/// is as none.
fn link_layer_option(options: &[u8], of_the_source: bool) -> Option<Option<Mac>> {
    let mut found = None;
    for option in NdpOptionsIterator::from_slice(options) {
        let address = match option.ok()? {
            NdpOptionSlice::SourceLinkLayerAddress(o) if of_the_source => o.link_layer_address(),
            NdpOptionSlice::TargetLinkLayerAddress(o) if !of_the_source => o.link_layer_address(),
            _ => continue,
        };
        if found.is_none()
            && let Ok(bytes) = <[u8; 6]>::try_from(address)
        {
            let mac = Mac::new(bytes);
            if !mac.is_multicast() && !mac.is_zero() {
                found = Some(mac);
            }
        }
    }
    Some(found)
}

/// An echo request, which every host answers: sent to all of a link at once, it finds them.
pub fn echo_request(id: u16, sequence: u16) -> Vec<u8> {
    let echo = IcmpEchoHeader { id, seq: sequence };
    Icmpv6Header::new(Icmpv6Type::EchoRequest(echo))
        .to_bytes()
        .to_vec()
}

/// A solicitation for `target`, from the host of `source_mac`: the answer tells the target's MAC.
pub fn solicitation(target: Ipv6Addr, source_mac: Mac) -> Vec<u8> {
    let mut packet = Icmpv6Header::new(Icmpv6Type::NeighborSolicitation)
        .to_bytes()
        .to_vec();
    packet.extend_from_slice(&target.octets());
    packet.extend_from_slice(&[OPTION_SOURCE_LINK_LAYER, 1]);
    packet.extend_from_slice(&source_mac.bytes());
    packet
}

/// A router solicitation, from the host of `source_mac`: every router of the link answers it
/// with its advertisement, which it otherwise sends every few minutes.
pub fn router_solicitation(source_mac: Mac) -> Vec<u8> {
    let mut packet = Icmpv6Header::new(Icmpv6Type::RouterSolicitation)
        .to_bytes()
        .to_vec();
    packet.extend_from_slice(&[OPTION_SOURCE_LINK_LAYER, 1]);
    packet.extend_from_slice(&source_mac.bytes());
    packet
}

/// The group that the host of an address listens to for the solicitations of that address:
/// `ff02::1:ffXX:XXXX`, with the address's last three bytes.
pub fn solicited_node(target: Ipv6Addr) -> Ipv6Addr {
    let o = target.octets();
    Ipv6Addr::from([
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, o[13], o[14], o[15],
    ])
}

/// Whether the message is a router solicitation: a host that comes to the link asks its
/// routers for their advertisements at once.
pub fn is_router_solicitation(data: &[u8]) -> bool {
    data.len() >= 8 && data[0] == ROUTER_SOLICITATION && data[1] == 0
}

const ROUTER_SOLICITATION: u8 = 133;
const ROUTER_ADVERTISEMENT: u8 = 134;
/// The option of the encrypted DNS resolvers of the network (DNR, RFC 9463, section 6).
const OPTION_DNR: u8 = 144;
/// The keys of a service's parameters (RFC 9460, section 14.3.2), in the order they go.
const SVC_ALPN: u16 = 1;
const SVC_PORT: u16 = 3;
const SVC_DOHPATH: u16 = 7;

/// An encrypted DNS resolver, as a router advertisement tells it (RFC 9463, section 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dnr {
    /// Lower first: a client that can't use one tries the next.
    pub priority: u16,
    /// The name its certificate is for, which the client checks.
    pub name: String,
    pub addresses: Vec<Ipv6Addr>,
    /// Its protocols, as `dot`, `h2` and `doq`.
    pub alpn: Vec<String>,
    /// Its port, where it is not its protocols' own.
    pub port: Option<u16>,
    /// The URI template of DNS over HTTPS, with `h2`.
    pub dohpath: Option<String>,
}

/// A name as a DNS message has it: each label after its length, and the root's empty one.
fn wire_name(name: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(name.len() + 2);
    for label in name
        .trim_end_matches('.')
        .split('.')
        .filter(|label| !label.is_empty())
    {
        let label = &label.as_bytes()[..label.len().min(63)];
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label);
    }
    bytes.push(0);
    bytes
}

fn length_and(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_be_bytes());
    bytes.extend_from_slice(value);
}

/// The option that tells one resolver, for `lifetime`: none, of one too long for an option,
/// which can't be longer than 255 times 8 bytes.
pub fn dnr_option(dnr: &Dnr, lifetime: Duration) -> Option<Vec<u8>> {
    let mut params = Vec::new();
    let mut alpn = Vec::new();
    for protocol in &dnr.alpn {
        alpn.push(u8::try_from(protocol.len()).ok()?);
        alpn.extend_from_slice(protocol.as_bytes());
    }
    params.extend_from_slice(&SVC_ALPN.to_be_bytes());
    length_and(&mut params, &alpn);
    if let Some(port) = dnr.port {
        params.extend_from_slice(&SVC_PORT.to_be_bytes());
        length_and(&mut params, &port.to_be_bytes());
    }
    if let Some(path) = &dnr.dohpath {
        params.extend_from_slice(&SVC_DOHPATH.to_be_bytes());
        length_and(&mut params, path.as_bytes());
    }
    let addresses: Vec<u8> = dnr.addresses.iter().flat_map(Ipv6Addr::octets).collect();
    let seconds = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
    let mut option = vec![OPTION_DNR, 0];
    option.extend_from_slice(&dnr.priority.to_be_bytes());
    option.extend_from_slice(&seconds.to_be_bytes());
    length_and(&mut option, &wire_name(&dnr.name));
    length_and(&mut option, &addresses);
    length_and(&mut option, &params);
    // Padded with zeros to a whole number of 8 bytes, which its length counts.
    option.resize(option.len().div_ceil(8) * 8, 0);
    option[1] = u8::try_from(option.len() / 8).ok()?;
    Some(option)
}

/// The flags of DHCPv6 of a link's routers, as their advertisements say them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    /// M: the hosts get their addresses over DHCPv6.
    pub managed: bool,
    /// O: the hosts get the rest of their configuration over DHCPv6.
    pub other: bool,
}

/// A router advertisement of `options` alone, from the host of `source_mac`: of a router that
/// is no default router, with a lifetime of zero, and that says nothing else of the link, no
/// network, no hop limit. Its flags of DHCPv6 are the link's routers' own: a host takes them of
/// the last advertisement it heard, as Linux and NetworkManager do, and one with none on a link
/// of DHCPv6 would stop its client.
pub fn router_advertisement(options: &[Vec<u8>], source_mac: Mac, flags: Flags) -> Vec<u8> {
    // Its type, its code, the checksum, the hop limit, the flags, the router's lifetime, and
    // the two times: all zero but the type and the flags.
    let mut packet = vec![0u8; 16];
    packet[0] = ROUTER_ADVERTISEMENT;
    packet[5] = (u8::from(flags.managed) << 7) | (u8::from(flags.other) << 6);
    for option in options {
        packet.extend_from_slice(option);
    }
    packet.extend_from_slice(&[OPTION_SOURCE_LINK_LAYER, 1]);
    packet.extend_from_slice(&source_mac.bytes());
    packet
}

/// Every host of a link.
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// Every router of a link.
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn the_dnr_option_is_radvds_own_byte_for_byte() {
        // What radvd 2.21 of radvd-project's main branch (2834c10) sent, caught on a LAN
        // (2026-12-14): of `DNR dns.local.myol.es { AdvDNRPriority 1; AdvDNRAddr
        // fd51:2124:d80d::75; AdvDNRSvcAlpn "h2,dot,doq"; AdvDNRSvcDohpath "/dns-query{?dns}";
        // AdvDNRLifetime 300; }`.
        let radvd = "900b0001 0000012c 00130364 6e73056c 6f63616c 046d796f 6c026573 000010fd \
                     512124d8 0d000000 00000000 00007500 23000100 0b026832 03646f74 03646f71 \
                     00070010 2f646e73 2d717565 72797b3f 646e737d 00000000";
        let radvd: Vec<u8> = radvd
            .split_whitespace()
            .flat_map(|word| {
                (0..word.len())
                    .step_by(2)
                    .map(move |i| u8::from_str_radix(&word[i..i + 2], 16).unwrap())
            })
            .collect();
        let dnr = Dnr {
            priority: 1,
            name: "dns.local.myol.es".to_string(),
            addresses: vec!["fd51:2124:d80d::75".parse().unwrap()],
            alpn: vec!["h2".to_string(), "dot".to_string(), "doq".to_string()],
            port: None,
            dohpath: Some("/dns-query{?dns}".to_string()),
        };
        assert_eq!(dnr_option(&dnr, Duration::from_secs(300)).unwrap(), radvd);
    }

    #[test]
    fn a_dnr_option_with_a_port_has_it_between_alpn_and_dohpath_and_is_padded() {
        let dnr = Dnr {
            priority: 2,
            name: "dns.example.com.".to_string(),
            addresses: vec!["fd00::53".parse().unwrap(), "fd00::54".parse().unwrap()],
            alpn: vec!["dot".to_string()],
            port: Some(8853),
            dohpath: None,
        };
        let option = dnr_option(&dnr, Duration::ZERO).unwrap();
        assert_eq!(option.len() % 8, 0);
        assert_eq!(usize::from(option[1]) * 8, option.len());
        assert_eq!(&option[2..8], &[0, 2, 0, 0, 0, 0]);
        // The name, of the root's label once though written with its dot.
        assert_eq!(&option[8..10], &[0, 17]);
        assert_eq!(&option[10..27], b"\x03dns\x07example\x03com\x00");
        assert_eq!(&option[27..29], &[0, 32]);
        let params = 29 + 32;
        // alpn, then the port, 8853, and no dohpath.
        assert_eq!(&option[params..params + 2], &[0, 14]);
        assert_eq!(
            &option[params + 2..params + 16],
            &[0, 1, 0, 4, 3, b'd', b'o', b't', 0, 3, 0, 2, 0x22, 0x95]
        );
        assert!(option[params + 16..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn an_advertisement_says_nothing_but_its_options_and_its_mac() {
        let option = vec![OPTION_DNR, 1, 0, 0, 0, 0, 0, 0];
        let packet =
            super::router_advertisement(std::slice::from_ref(&option), mac(), Flags::default());
        assert_eq!(packet[0], 134);
        // No hop limit, no flag, no router's lifetime, no time.
        assert!(packet[1..16].iter().all(|byte| *byte == 0));
        assert_eq!(&packet[16..24], &option[..]);
        assert_eq!(&packet[24..], &[1, 1, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(is_router_solicitation(&router_solicitation(mac())));
        assert!(!is_router_solicitation(&packet));
    }

    const ECHO_REPLY: u8 = 129;
    const NEIGHBOR_ADVERTISEMENT: u8 = 136;
    const OPTION_TARGET_LINK_LAYER: u8 = 2;

    fn mac() -> Mac {
        Mac::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
    }

    fn target() -> Ipv6Addr {
        "2001:db8::abcd:1234".parse().unwrap()
    }

    fn advertisement(flags: u8, options: &[u8]) -> Vec<u8> {
        let mut packet = vec![NEIGHBOR_ADVERTISEMENT, 0, 0, 0, flags, 0, 0, 0];
        packet.extend_from_slice(&target().octets());
        packet.extend_from_slice(options);
        packet
    }

    #[test]
    fn a_solicitation_written_reads_back() {
        let packet = solicitation(target(), mac());
        assert_eq!(packet.len(), 32);
        assert_eq!(
            Message::parse(&packet),
            Some(Message::Solicitation {
                target: target(),
                source_mac: Some(mac())
            })
        );
    }

    #[test]
    fn an_advertisement_tells_its_target_its_mac_and_whether_it_was_asked() {
        let option = [
            OPTION_TARGET_LINK_LAYER,
            1,
            0x00,
            0x11,
            0x22,
            0x33,
            0x44,
            0x55,
        ];
        assert_eq!(
            Message::parse(&advertisement(0x60, &option)),
            Some(Message::Advertisement {
                target: target(),
                target_mac: Some(mac()),
                solicited: true
            })
        );
        assert_eq!(
            Message::parse(&advertisement(0x20, &[])),
            Some(Message::Advertisement {
                target: target(),
                target_mac: None,
                solicited: false
            })
        );
        // The option of the other type is not its MAC, and an option unknown is passed over.
        let other = [
            OPTION_SOURCE_LINK_LAYER,
            1,
            1,
            2,
            3,
            4,
            5,
            6,
            14,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        assert_eq!(
            Message::parse(&advertisement(0, &other)),
            Some(Message::Advertisement {
                target: target(),
                target_mac: None,
                solicited: false
            })
        );
    }

    #[test]
    fn a_mac_that_no_host_has_is_as_none() {
        for bytes in [[0x33, 0x33, 0, 0, 0, 1], [0; 6]] {
            let mut option = vec![OPTION_TARGET_LINK_LAYER, 1];
            option.extend_from_slice(&bytes);
            assert_eq!(
                Message::parse(&advertisement(0, &option)),
                Some(Message::Advertisement {
                    target: target(),
                    target_mac: None,
                    solicited: false
                })
            );
        }
        // A link-layer address longer than Ethernet's.
        let long = [
            OPTION_TARGET_LINK_LAYER,
            2,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
        ];
        assert_eq!(
            Message::parse(&advertisement(0, &long)),
            Some(Message::Advertisement {
                target: target(),
                target_mac: None,
                solicited: false
            })
        );
    }

    #[test]
    fn what_is_not_well_formed_is_no_message() {
        let good = advertisement(
            0,
            &[
                OPTION_TARGET_LINK_LAYER,
                1,
                0x00,
                0x11,
                0x22,
                0x33,
                0x44,
                0x55,
            ],
        );
        for length in 0..good.len() {
            if length == 24 {
                // Whole, without its option.
                continue;
            }
            assert_eq!(Message::parse(&good[..length]), None, "cut at {length}");
        }
        assert_eq!(
            Message::parse(&advertisement(
                0,
                &[OPTION_TARGET_LINK_LAYER, 0, 0, 0, 0, 0, 0, 0]
            )),
            None,
            "an option of length zero"
        );
        assert_eq!(
            Message::parse(&advertisement(
                0,
                &[OPTION_TARGET_LINK_LAYER, 2, 0, 0, 0, 0, 0, 0]
            )),
            None,
            "an option longer than the message"
        );
        let mut coded = good.clone();
        coded[1] = 1;
        assert_eq!(Message::parse(&coded), None, "a code that isn't zero");
        let mut group = good;
        group[8] = 0xff;
        assert_eq!(Message::parse(&group), None, "a group as the target");
        assert_eq!(
            Message::parse(&[137, 0, 0, 0, 0, 0, 0, 0]),
            None,
            "another type"
        );
    }

    /// A router advertisement: its flags and its lifetime as a router, then its options.
    pub(crate) fn router_advertisement(flags: u8, router: u16, options: &[u8]) -> Vec<u8> {
        let mut packet = vec![134, 0, 0, 0, 64, flags];
        packet.extend_from_slice(&router.to_be_bytes());
        packet.extend_from_slice(&[0; 8]);
        packet.extend_from_slice(options);
        packet
    }

    /// The option of a network: its length, its flags and its two lifetimes.
    pub(crate) fn prefix_option(
        network: &str,
        length: u8,
        flags: u8,
        valid: u32,
        preferred: u32,
    ) -> Vec<u8> {
        let mut option = vec![3, 4, length, flags];
        option.extend_from_slice(&valid.to_be_bytes());
        option.extend_from_slice(&preferred.to_be_bytes());
        option.extend_from_slice(&[0; 4]);
        option.extend_from_slice(&network.parse::<Ipv6Addr>().unwrap().octets());
        option
    }

    #[test]
    fn a_router_advertisement_tells_its_mac_and_the_networks_of_its_link() {
        let mut options = vec![OPTION_SOURCE_LINK_LAYER, 1, 2, 0, 0, 0, 0, 9];
        options.extend(prefix_option("2001:db8:1::", 64, 0xc0, 86400, 14400));
        // Its bits past the length are not of the network.
        options.extend(prefix_option("fd00:1::ffff", 64, 0x80, u32::MAX, 0));
        // Not networks of the link to tell: its own, a group, and every address.
        options.extend(prefix_option("fe80::", 64, 0xc0, 600, 600));
        options.extend(prefix_option("ff02::", 16, 0xc0, 600, 600));
        options.extend(prefix_option("::", 0, 0xc0, 600, 600));
        // Said again: the last holds.
        options.extend(prefix_option("2001:db8:1::", 64, 0xc0, 7200, 0));
        let network = |text: &str| Network::new(text.parse().unwrap(), 64).unwrap();
        assert_eq!(
            Message::parse(&router_advertisement(0x80, 1800, &options)),
            Some(Message::RouterAdvertisement {
                source_mac: Some(Mac::new([2, 0, 0, 0, 0, 9])),
                router: Duration::from_secs(1800),
                managed: true,
                other: false,
                prefixes: vec![
                    Advertised {
                        network: network("2001:db8:1::"),
                        on_link: true,
                        autonomous: true,
                        valid: Some(Duration::from_secs(7200)),
                        preferred: Some(Duration::ZERO),
                    },
                    Advertised {
                        network: network("fd00:1::"),
                        on_link: true,
                        autonomous: false,
                        valid: None,
                        preferred: Some(Duration::ZERO),
                    },
                ],
            })
        );
        assert_eq!(
            Message::parse(&router_advertisement(0, 0, &[])),
            Some(Message::RouterAdvertisement {
                source_mac: None,
                router: Duration::ZERO,
                managed: false,
                other: false,
                prefixes: Vec::new(),
            })
        );
        let many: Vec<u8> = (0..40u16)
            .flat_map(|n| prefix_option(&format!("2001:db8:{n:x}::"), 64, 0xc0, 600, 600))
            .collect();
        let Some(Message::RouterAdvertisement { prefixes, .. }) =
            Message::parse(&router_advertisement(0, 0, &many))
        else {
            panic!("not read");
        };
        assert_eq!(prefixes.len(), PREFIXES_EACH);
        let mut short = router_advertisement(0, 0, &options);
        short.truncate(short.len() - 1);
        assert_eq!(Message::parse(&short), None, "an option cut short");
        assert_eq!(Message::parse(&[134, 0, 0, 0, 64, 0, 0, 0]), None);
    }

    #[test]
    fn a_router_solicitation_tells_who_asks() {
        assert_eq!(
            router_solicitation(Mac::new([2, 0, 0, 0, 0, 1])),
            [133, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 1]
        );
    }

    #[test]
    fn an_echo_reply_tells_whose_request_it_answers() {
        let mut reply = echo_request(0xbeef, 7);
        assert_eq!(Message::parse(&reply), None, "a request is not read");
        reply[0] = ECHO_REPLY;
        reply.extend_from_slice(b"payload");
        assert_eq!(
            Message::parse(&reply),
            Some(Message::EchoReply {
                id: 0xbeef,
                sequence: 7
            })
        );
    }

    #[test]
    fn the_group_of_an_address_has_its_last_three_bytes() {
        assert_eq!(
            solicited_node(target()),
            "ff02::1:ffcd:1234".parse::<Ipv6Addr>().unwrap()
        );
    }
}
