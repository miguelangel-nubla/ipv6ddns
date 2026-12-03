//! The device's announcement by mDNS, by which Home Assistant finds it: as an ESPHome device
//! announces itself, on the interfaces of the addresses it listens on.
//!
//! Before it announces itself, it looks for a second and a half for another device of its name,
//! or of its MAC under another name: one that is there already is left as it is, and this one
//! is not announced.

use std::collections::BTreeSet;
use std::net::IpAddr;

use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::rdata::{A, AAAA, PTR, SRV, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};

/// What the device is, among the services of the network.
const SERVICE: &str = "_esphomelib._tcp.local.";
const SERVICES: &str = "_services._dns-sd._udp.local.";
/// How long a client keeps the records of the host, and those of the service.
const HOST_TTL: u32 = 120;
const SERVICE_TTL: u32 = 4500;
const NOISE: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";

/// What the device is announced as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announced {
    pub name: String,
    pub friendly_name: String,
    pub mac: String,
    pub version: String,
    pub port: u16,
    /// Whether it has its key: a client then needs it.
    pub has_key: bool,
}

fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap_or_else(|_| Name::root())
}

impl Announced {
    fn instance(&self) -> Name {
        name(&format!("{}.{SERVICE}", self.name))
    }

    fn host(&self) -> Name {
        name(&format!("{}.local.", self.name))
    }

    /// The records of the device, with those addresses: each with its time to live, or none,
    /// to take them away.
    pub fn records(&self, addresses: &[IpAddr], goodbye: bool) -> (Vec<Record>, Vec<Record>) {
        let ttl = |ttl: u32| if goodbye { 0 } else { ttl };
        let unique = |mut record: Record| {
            record.mdns_cache_flush = true;
            record
        };
        let mac: String = self
            .mac
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect::<String>()
            .to_ascii_lowercase();
        let mut texts = vec![
            format!("friendly_name={}", self.friendly_name),
            format!("version={}", self.version),
            format!("mac={mac}"),
            "platform=ipv6ddns".to_string(),
            "network=ethernet".to_string(),
        ];
        texts.push(if self.has_key {
            format!("api_encryption={NOISE}")
        } else {
            format!("api_encryption_supported={NOISE}")
        });
        // A string of a TXT record is 255 bytes at the most.
        let text = TXT::try_new(
            texts
                .into_iter()
                .map(|text| text.into_bytes().into_iter().take(255).collect::<Vec<u8>>()),
        )
        .ok();
        let answers = vec![Record::from_rdata(
            name(SERVICE),
            ttl(SERVICE_TTL),
            RData::PTR(PTR(self.instance())),
        )];
        let mut additionals = vec![unique(Record::from_rdata(
            self.instance(),
            ttl(HOST_TTL),
            RData::SRV(SRV::new(0, 0, self.port, self.host())),
        ))];
        if let Some(text) = text {
            additionals.push(unique(Record::from_rdata(
                self.instance(),
                ttl(SERVICE_TTL),
                RData::TXT(text),
            )));
        }
        for ip in addresses {
            let data = match ip {
                IpAddr::V4(v4) => RData::A(A(*v4)),
                IpAddr::V6(v6) => RData::AAAA(AAAA(*v6)),
            };
            additionals.push(unique(Record::from_rdata(self.host(), ttl(HOST_TTL), data)));
        }
        (answers, additionals)
    }

    /// The announcement, unasked: every record as an answer.
    pub fn announcement(&self, addresses: &[IpAddr], goodbye: bool) -> Message {
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.metadata.authoritative = true;
        let (answers, additionals) = self.records(addresses, goodbye);
        message.answers = answers;
        message.answers.extend(additionals);
        message
    }

    /// The answer to a query, of the records it asks for: none, of a query of others' names.
    /// `legacy` is of a client that asks from another port than mDNS's, which is answered as
    /// DNS is, to itself.
    pub fn answer(&self, query: &Message, addresses: &[IpAddr], legacy: bool) -> Option<Message> {
        if query.metadata.message_type != MessageType::Query {
            return None;
        }
        let (all_answers, all_additionals) = self.records(addresses, false);
        let mut answers: Vec<Record> = Vec::new();
        for question in &query.queries {
            let asked = question.name().to_lowercase();
            let kind = question.query_type();
            let wants = |of: RecordType| kind == of || kind == RecordType::ANY;
            if asked == name(SERVICES) && wants(RecordType::PTR) {
                answers.push(Record::from_rdata(
                    name(SERVICES),
                    SERVICE_TTL,
                    RData::PTR(PTR(name(SERVICE))),
                ));
            } else if asked == name(SERVICE) && wants(RecordType::PTR) {
                answers.extend(all_answers.iter().cloned());
            } else if asked == self.instance().to_lowercase() {
                answers.extend(
                    all_additionals
                        .iter()
                        .filter(|record| {
                            record.name.to_lowercase() == asked && wants(record.record_type())
                        })
                        .cloned(),
                );
            } else if asked == self.host().to_lowercase() {
                answers.extend(
                    all_additionals
                        .iter()
                        .filter(|record| {
                            record.name.to_lowercase() == asked && wants(record.record_type())
                        })
                        .cloned(),
                );
            }
        }
        // A question asked again, or one of ANY beside one of a type, is answered once.
        let mut seen = BTreeSet::new();
        answers.retain(|record| seen.insert(format!("{} {}", record.name, record.data)));
        if answers.is_empty() {
            return None;
        }
        let mut message = Message::new(
            if legacy { query.metadata.id } else { 0 },
            MessageType::Response,
            OpCode::Query,
        );
        message.metadata.authoritative = true;
        let given: BTreeSet<String> = answers
            .iter()
            .map(|record| format!("{} {}", record.name, record.data))
            .collect();
        message.additionals = all_additionals
            .into_iter()
            .filter(|record| !given.contains(&format!("{} {}", record.name, record.data)))
            .collect();
        message.answers = answers;
        if legacy {
            // As DNS answers: with the question, no flush of caches, and a short life.
            message.queries = query.queries.clone();
            for record in message.answers.iter_mut().chain(&mut message.additionals) {
                record.mdns_cache_flush = false;
                record.ttl = record.ttl.min(10);
            }
        }
        Some(message)
    }

    /// Whether a response is of another device of this name, or of this MAC under another.
    pub fn conflicts(&self, response: &Message) -> bool {
        // The device's own question, while it looks, is a query: never a conflict.
        if response.metadata.message_type != MessageType::Response {
            return false;
        }
        let instance = self.instance().to_lowercase();
        let mac: String = self
            .mac
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect::<String>()
            .to_ascii_lowercase();
        response
            .answers
            .iter()
            .chain(&response.additionals)
            .any(|record| {
                let owner = record.name.to_lowercase();
                match &record.data {
                    RData::PTR(target) => target.0.to_lowercase() == instance,
                    RData::SRV(_) => owner == instance,
                    RData::TXT(text) => {
                        let of_mac = text.txt_data.iter().any(|part| {
                            String::from_utf8_lossy(part)
                                .eq_ignore_ascii_case(&format!("mac={mac}"))
                        });
                        owner == instance || (of_mac && owner != instance)
                    }
                    _ => false,
                }
            })
    }
}

/// The question of who is a device of the network: asked where the announcement is made.
#[cfg(any(target_os = "linux", target_vendor = "apple", test))]
fn who() -> Message {
    let mut message = Message::new(0, MessageType::Query, OpCode::Query);
    message.add_query(hickory_proto::op::Query::query(
        name(SERVICE),
        RecordType::PTR,
    ));
    message
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub use network::run;

/// Where the discovery has no socket of a link's protocols, as on Windows and the BSDs, the
/// device is not announced: Home Assistant adds it by its address.
#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
pub async fn run(state: crate::app::State, _stop: tokio_util::sync::CancellationToken) {
    if state.device.is_some() {
        tracing::warn!(
            "the device of Home Assistant is not announced on this system: add it in Home Assistant by its address, with the ESPHome integration"
        );
    }
}

/// The announcement on the network: its sockets, and what it says and answers.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod network {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use discovery::sys::LinkUdp;
    use hickory_proto::op::Message;
    use tokio::time::{Instant, sleep, sleep_until};
    use tokio_util::sync::CancellationToken;
    use tracing::{debug, error, info, warn};

    use super::{Announced, SERVICE, who};
    use crate::app::State;

    /// The announcement being sent, over its seconds: one at a time, and none past the
    /// goodbye, or the device would be said to be there after it said it was gone.
    #[derive(Default)]
    struct Burst(Option<tokio::task::JoinHandle<()>>);

    impl Burst {
        /// Sends `this`, in place of the one before.
        fn start(&mut self, this: impl Future<Output = ()> + Send + 'static) {
            if let Some(before) = self.0.replace(tokio::spawn(this)) {
                before.abort();
            }
        }

        /// Ends the one being sent, and returns once nothing more of it can go.
        async fn end(&mut self) {
            if let Some(going) = self.0.take() {
                going.abort();
                let _ = going.await;
            }
        }
    }

    const PORT: u16 = 5353;
    const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
    const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
    /// How long another device of the name is looked for.
    const LOOK: Duration = Duration::from_millis(1500);
    /// How often the interfaces are read again.
    const AGAIN: Duration = Duration::from_secs(10);

    /// The device's addresses of each interface: those of its sockets, but of the loopback and of
    /// a link alone, which no other machine can use. And the ports it listens on.
    fn interfaces(state: &State) -> (BTreeMap<u32, Vec<IpAddr>>, BTreeSet<u16>) {
        let machine = crate::listen::machine();
        let mut by_index: BTreeMap<u32, Vec<IpAddr>> = BTreeMap::new();
        let mut ports = BTreeSet::new();
        for socket in state
            .listening()
            .into_iter()
            .filter(|socket| socket.scheme == "esphome")
        {
            let ip = socket.at.ip();
            ports.insert(socket.at.port());
            let link = match ip {
                IpAddr::V4(v4) => v4.is_link_local(),
                IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
            };
            if ip.is_loopback() || link {
                continue;
            }
            if let Some(local) = machine.iter().find(|local| local.ip == ip) {
                by_index.entry(local.index).or_default().push(ip);
            }
        }
        (by_index, ports)
    }

    /// The two sockets of mDNS, of each family.
    struct Sockets {
        v4: LinkUdp,
        v6: Option<LinkUdp>,
    }

    impl Sockets {
        fn open() -> std::io::Result<Self> {
            let v4 = LinkUdp::open(SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT)), true)?;
            v4.hops(255)?;
            v4.loop_back(true)?;
            let v6 = LinkUdp::open(SocketAddr::from((Ipv6Addr::UNSPECIFIED, PORT)), true).ok();
            if let Some(v6) = &v6 {
                v6.hops(255)?;
                v6.loop_back(true)?;
            }
            Ok(Self { v4, v6 })
        }

        fn join(&self, index: u32) {
            if let Err(error) = self.v4.join(IpAddr::V4(GROUP_V4), index) {
                debug!(index, %error, "the group of mDNS is not joined on an interface, over IPv4");
            }
            if let Some(v6) = &self.v6
                && let Err(error) = v6.join(IpAddr::V6(GROUP_V6), index)
            {
                debug!(index, %error, "the group of mDNS is not joined on an interface, over IPv6");
            }
        }

        /// Sends to the group, on an interface, by each family its addresses there have.
        async fn send(&self, message: &Message, index: u32, addresses: &[IpAddr]) {
            let Ok(bytes) = message.to_vec() else { return };
            if addresses.iter().any(IpAddr::is_ipv4) || addresses.is_empty() {
                let _ = self
                    .v4
                    .send(&bytes, SocketAddr::from((GROUP_V4, PORT)), index)
                    .await;
            }
            if let Some(v6) = &self.v6
                && (addresses.iter().any(IpAddr::is_ipv6) || addresses.is_empty())
            {
                let _ = v6
                    .send(&bytes, SocketAddr::from((GROUP_V6, PORT)), index)
                    .await;
            }
        }

        async fn receive(&self) -> std::io::Result<discovery::sys::Datagram> {
            match &self.v6 {
                Some(v6) => tokio::select! {
                    got = self.v4.receive() => got,
                    got = v6.receive() => got,
                },
                None => self.v4.receive().await,
            }
        }
    }

    /// Announces the device, and answers who asks for it, until `stop`: then it takes its
    /// announcement away.
    pub async fn run(state: State, stop: CancellationToken) {
        let Some(server) = state.device.clone() else {
            return;
        };
        let has_key = || {
            server
                .key
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some()
        };
        // Its sockets first: the port, and the interfaces of their addresses.
        let (mut interfaces, port) = loop {
            let (interfaces, ports) = self::interfaces(&state);
            if let Some(&port) = ports.first()
                && !interfaces.is_empty()
            {
                // Said once, where the port is chosen: it is not looked at again.
                if ports.len() > 1 {
                    warn!(
                        "the device listens on several ports, and only one is announced: the lowest, {port}"
                    );
                }
                break (interfaces, port);
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = sleep(Duration::from_secs(1)) => {}
            }
        };
        let sockets = match Sockets::open() {
            Ok(sockets) => Arc::new(sockets),
            Err(error) => {
                return error!(
                    "the device can't be announced: mDNS's port can't be had: {error}. Add it in Home Assistant by its address"
                );
            }
        };
        let mut device = Announced {
            name: server.device.name.clone(),
            friendly_name: server.device.friendly_name.clone(),
            mac: server.device.mac.clone(),
            version: server.device.version.clone(),
            port,
            has_key: has_key(),
        };
        for index in interfaces.keys() {
            sockets.join(*index);
        }
        // Another device of the name, or of the MAC under another, already there.
        for (index, addresses) in &interfaces {
            sockets.send(&who(), *index, addresses).await;
        }
        let until = Instant::now() + LOOK;
        loop {
            let got = tokio::select! {
                () = stop.cancelled() => return,
                () = sleep_until(until) => break,
                got = sockets.receive() => got,
            };
            let Ok(datagram) = got else { continue };
            if Message::from_vec(&datagram.data).is_ok_and(|message| device.conflicts(&message)) {
                return error!(
                    "a device named {} is announced already on the network by {}, or one of the MAC {} under another name: this one is not announced, and the other is left as it is. Give this one another homeassistant.name, or add it in Home Assistant by its address",
                    device.name, datagram.from, device.mac
                );
            }
        }
        let announce = |sockets: Arc<Sockets>,
                        device: Announced,
                        interfaces: Vec<(u32, Vec<IpAddr>)>| async move {
            // Three times, a second apart and then two, as RFC 6762 has it.
            for wait in [0, 1, 2] {
                sleep(Duration::from_secs(wait)).await;
                for (index, addresses) in &interfaces {
                    sockets
                        .send(&device.announcement(addresses, false), *index, addresses)
                        .await;
                }
            }
        };
        let mut burst = Burst::default();
        burst.start(announce(
            Arc::clone(&sockets),
            device.clone(),
            interfaces.clone().into_iter().collect(),
        ));
        info!(name = %device.name, port, "the device is announced, as {}.{SERVICE}", device.name);
        let mut next = Instant::now() + AGAIN;
        loop {
            let got = tokio::select! {
                () = stop.cancelled() => break,
                () = sleep_until(next) => {
                    next = Instant::now() + AGAIN;
                    // Its addresses, and whether it has its key, as they are now.
                    let (now, _) = self::interfaces(&state);
                    let keyed = has_key();
                    if now != interfaces || keyed != device.has_key {
                        device.has_key = keyed;
                        for index in now.keys().filter(|index| !interfaces.contains_key(index)) {
                            sockets.join(*index);
                        }
                        interfaces = now;
                        burst.start(announce(Arc::clone(&sockets), device.clone(), interfaces.clone().into_iter().collect()));
                    }
                    continue;
                }
                got = sockets.receive() => got,
            };
            let Ok(datagram) = got else { continue };
            let Some(addresses) = interfaces.get(&datagram.index) else {
                continue;
            };
            let Ok(query) = Message::from_vec(&datagram.data) else {
                continue;
            };
            let legacy = datagram.from.port() != PORT;
            let Some(answer) = device.answer(&query, addresses, legacy) else {
                continue;
            };
            let Ok(bytes) = answer.to_vec() else { continue };
            let socket = if datagram.from.is_ipv4() {
                Some(&sockets.v4)
            } else {
                sockets.v6.as_ref()
            };
            let to = if legacy {
                datagram.from
            } else if datagram.from.is_ipv4() {
                SocketAddr::from((GROUP_V4, PORT))
            } else {
                SocketAddr::from((GROUP_V6, PORT))
            };
            if let Some(socket) = socket {
                let _ = socket.send(&bytes, to, datagram.index).await;
            }
        }
        // Its announcement is taken away: Home Assistant knows it is gone.
        burst.end().await;
        for (index, addresses) in &interfaces {
            sockets
                .send(&device.announcement(addresses, true), *index, addresses)
                .await;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test(start_paused = true)]
        async fn nothing_of_an_announcement_goes_once_it_is_ended() {
            let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let send = |sent: Arc<std::sync::atomic::AtomicUsize>| async move {
                for wait in [0, 1, 2] {
                    sleep(Duration::from_secs(wait)).await;
                    sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            };
            let mut burst = Burst::default();
            burst.start(send(Arc::clone(&sent)));
            sleep(Duration::from_millis(500)).await;
            // Another in its place: the first ends.
            burst.start(send(Arc::clone(&sent)));
            sleep(Duration::from_millis(500)).await;
            assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 2);
            burst.end().await;
            sleep(Duration::from_secs(5)).await;
            assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 2);
        }

        fn socket(scheme: &'static str, at: SocketAddr) -> crate::app::Socket {
            crate::app::Socket {
                listener: "lan".into(),
                names: Vec::new(),
                default: false,
                resolver: None,
                scheme,
                at,
            }
        }

        #[test]
        fn the_port_and_the_interfaces_announced_are_those_the_device_listens_on() {
            // An address of this machine that others can reach: none, and there is nothing to
            // announce on.
            let Some(local) = crate::listen::machine().into_iter().find(|local| {
                !local.ip.is_loopback()
                    && match local.ip {
                        IpAddr::V4(v4) => !v4.is_link_local(),
                        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 != 0xfe80,
                    }
            }) else {
                return;
            };
            let state = State::empty();
            *state.sockets.write().unwrap() = vec![
                socket("esphome", SocketAddr::new(local.ip, 7053)),
                socket("esphome", SocketAddr::from(([127, 0, 0, 1], 7053))),
                socket("dns", SocketAddr::new(local.ip, 53)),
            ];
            let (on, ports) = interfaces(&state);
            assert_eq!(
                ports,
                BTreeSet::from([7053]),
                "the port it listens on, not 6053"
            );
            assert_eq!(
                on,
                BTreeMap::from([(local.index, vec![local.ip])]),
                "of its addresses alone, and not the loopback's"
            );

            // Of two ports, both: the lowest is announced.
            state
                .sockets
                .write()
                .unwrap()
                .push(socket("esphome", SocketAddr::new(local.ip, 7000)));
            assert_eq!(interfaces(&state).1, BTreeSet::from([7000, 7053]));

            // None open: nothing to announce yet.
            state.sockets.write().unwrap().clear();
            assert_eq!(interfaces(&state), (BTreeMap::new(), BTreeSet::new()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> Announced {
        Announced {
            name: "ipv6ddns".into(),
            friendly_name: "ipv6ddns".into(),
            mac: "02:11:22:33:44:55".into(),
            version: "0.0.0".into(),
            port: 6053,
            has_key: true,
        }
    }

    fn addresses() -> Vec<IpAddr> {
        vec!["192.168.1.2".parse().unwrap(), "fd00::2".parse().unwrap()]
    }

    fn told(message: &Message) -> Vec<String> {
        // Each string of a TXT record apart, as a client reads them.
        let data = |record: &Record| match &record.data {
            RData::TXT(text) => text
                .txt_data
                .iter()
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<Vec<_>>()
                .join(" "),
            other => other.to_string(),
        };
        message
            .answers
            .iter()
            .chain(&message.additionals)
            .map(|record| {
                format!(
                    "{} {} {} {}",
                    record.name,
                    record.ttl,
                    record.record_type(),
                    data(record)
                )
            })
            .collect()
    }

    #[test]
    fn the_device_is_announced_as_an_esphome_device_is() {
        let message =
            Message::from_vec(&device().announcement(&addresses(), false).to_vec().unwrap())
                .unwrap();
        assert!(
            message.metadata.authoritative
                && message.metadata.message_type == MessageType::Response
        );
        assert_eq!(
            told(&message),
            [
                "_esphomelib._tcp.local. 4500 PTR ipv6ddns._esphomelib._tcp.local.",
                "ipv6ddns._esphomelib._tcp.local. 120 SRV 0 0 6053 ipv6ddns.local.",
                "ipv6ddns._esphomelib._tcp.local. 4500 TXT friendly_name=ipv6ddns version=0.0.0 mac=021122334455 platform=ipv6ddns network=ethernet api_encryption=Noise_NNpsk0_25519_ChaChaPoly_SHA256",
                "ipv6ddns.local. 120 A 192.168.1.2",
                "ipv6ddns.local. 120 AAAA fd00::2",
            ]
        );
        assert!(
            message.answers[1..]
                .iter()
                .all(|record| record.mdns_cache_flush),
            "the device's own records flush the caches"
        );
        let goodbye = device().announcement(&addresses(), true);
        assert!(goodbye.answers.iter().all(|record| record.ttl == 0));
        let mut waiting = device();
        waiting.has_key = false;
        assert!(
            told(&waiting.announcement(&addresses(), false))[2]
                .contains("api_encryption_supported=Noise")
        );
    }

    #[test]
    fn a_question_asked_twice_is_answered_once() {
        let mut query = Message::new(42, MessageType::Query, OpCode::Query);
        for _ in 0..50 {
            query.add_query(hickory_proto::op::Query::query(
                name("ipv6ddns.local."),
                RecordType::ANY,
            ));
        }
        let answer = device().answer(&query, &addresses(), true).unwrap();
        assert_eq!(answer.answers.len(), 2, "its A and its AAAA");
    }

    #[test]
    fn a_query_of_the_device_is_answered_and_one_of_others_is_not() {
        let query = |asked: &str, kind: RecordType| {
            let mut message = Message::new(42, MessageType::Query, OpCode::Query);
            message.add_query(hickory_proto::op::Query::query(name(asked), kind));
            message
        };
        let answer = device()
            .answer(
                &query("_esphomelib._tcp.local.", RecordType::PTR),
                &addresses(),
                false,
            )
            .unwrap();
        assert_eq!(
            (
                answer.answers.len(),
                answer.additionals.len(),
                answer.metadata.id
            ),
            (1, 4, 0)
        );
        let answer = device()
            .answer(
                &query("IPV6DDNS.local.", RecordType::A),
                &addresses(),
                false,
            )
            .unwrap();
        assert_eq!(told(&answer)[0], "ipv6ddns.local. 120 A 192.168.1.2");
        let answer = device()
            .answer(
                &query("_services._dns-sd._udp.local.", RecordType::PTR),
                &addresses(),
                false,
            )
            .unwrap();
        assert_eq!(
            told(&answer)[0],
            "_services._dns-sd._udp.local. 4500 PTR _esphomelib._tcp.local."
        );
        // From another port than mDNS's: answered as DNS is.
        let answer = device()
            .answer(
                &query("ipv6ddns._esphomelib._tcp.local.", RecordType::SRV),
                &addresses(),
                true,
            )
            .unwrap();
        assert_eq!(
            (
                answer.metadata.id,
                answer.queries.len(),
                answer.answers[0].ttl,
                answer.answers[0].mdns_cache_flush
            ),
            (42, 1, 10, false)
        );
        assert!(
            device()
                .answer(
                    &query("other._esphomelib._tcp.local.", RecordType::SRV),
                    &addresses(),
                    false
                )
                .is_none()
        );
        assert!(
            device()
                .answer(
                    &query("_http._tcp.local.", RecordType::PTR),
                    &addresses(),
                    false
                )
                .is_none()
        );
    }

    #[test]
    fn another_device_of_the_name_or_of_the_mac_is_a_conflict() {
        assert!(
            device().conflicts(&device().announcement(&addresses(), false)),
            "of the same name"
        );
        let mut renamed = device();
        renamed.name = "other".into();
        assert!(
            device().conflicts(&renamed.announcement(&addresses(), false)),
            "of the same MAC under another name"
        );
        renamed.mac = "02:aa:bb:cc:dd:ee".into();
        assert!(
            !device().conflicts(&renamed.announcement(&addresses(), false)),
            "another device"
        );
        assert!(!device().conflicts(&who()), "a query is none");
    }
}
