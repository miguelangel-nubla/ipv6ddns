//! The hosts of each link over IPv4: heard as they ask for each other, found by asking for
//! every address of the link's networks, and asked again before they expire.

use std::net::{IpAddr, Ipv4Addr};

use crate::Mac;
use crate::links::Link;
use crate::model::{Event, Origin, Protocol, Sighting, Way};
use crate::wire::arp::Message;

/// The longest prefix whose every address is asked for: a network of more addresses has those
/// around this machine's own asked for, as many as a /24 has.
const WHOLE_NETWORK: u8 = 22;
const AROUND: u8 = 24;

/// What an ARP message that came by `link`, in a frame from the MAC `frame_from`, tells the
/// table of hosts: its sender has the address it says it asks, or answers, from.
///
/// - **A sender that is not the frame's** is a proxy's word of another host, or a lie: any host
///   can write any MAC in a message, and none but its own in the frame a switch lets by.
/// - **A sender without an address** checks whether one is free, which is not its own yet.
/// - **An address outside the networks of the link** is nobody's the link can be told to reach.
pub fn interpret(data: &[u8], frame_from: Mac, link: &Link) -> Option<Event> {
    let message = Message::parse(data)?;
    let (mac, ip) = (message.sender_mac, message.sender_ip);
    if mac != frame_from || mac.is_multicast() || mac.is_zero() || mac == link.mac {
        return None;
    }
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || ip.is_loopback() {
        return None;
    }
    let way = if message.sender_ip == message.target_ip {
        Way::Announced
    } else if message.request {
        Way::Heard
    } else {
        Way::Answered
    };
    let sighting = Sighting::now(
        mac,
        IpAddr::V4(ip),
        Origin::Protocol {
            protocol: Protocol::Arp,
            way,
            on: link.interface.clone(),
        },
    );
    // This machine's own, from another MAC: a host that claims it, for the guard.
    if networks(link).any(|(own, _)| own == ip) {
        return Some(Event::OwnClaimed(sighting));
    }
    if !networks(link).any(|(own, prefix_len)| is_host_of(ip, own, prefix_len)) {
        return None;
    }
    Some(Event::Seen(sighting))
}

/// The IPv4 addresses of the link, each with the length of its prefix.
pub fn networks(link: &Link) -> impl Iterator<Item = (Ipv4Addr, u8)> {
    link.addresses
        .iter()
        .filter_map(|(ip, prefix_len)| match ip {
            IpAddr::V4(v4) => Some((*v4, (*prefix_len).min(32))),
            IpAddr::V6(_) => None,
        })
}

fn mask(prefix_len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix_len.min(32)))
        .unwrap_or(0)
}

/// Whether `ip` can be another host of the network of `own`: in it, and neither `own`, nor the
/// address of the network itself, nor the one every host of it takes.
fn is_host_of(ip: Ipv4Addr, own: Ipv4Addr, prefix_len: u8) -> bool {
    let (ip, own, mask) = (ip.to_bits(), own.to_bits(), mask(prefix_len));
    if ip == own || (ip ^ own) & mask != 0 {
        return false;
    }
    // A network of two addresses has no address of its own, and none for all.
    prefix_len >= 31 || (ip & !mask != 0 && ip & !mask != !mask)
}

/// The shortest time between two ARP questions: a hundred a second at most. The table's go at
/// it; a sweep's are spread wider, by [`sweep_gap`].
pub const PACE: std::time::Duration = std::time::Duration::from_millis(10);

/// What part of `rediscover` a sweep is spread over: of the default twenty minutes, two.
const SPREAD: u32 = 10;

/// The longest time between two questions of a sweep, so that a small network is not asked
/// slower than a second each.
const SLOWEST: std::time::Duration = std::time::Duration::from_secs(1);

/// The time between two questions of a sweep of `questions` addresses, of every network
/// together: the sweep spread over a tenth of `rediscover`, so that each broadcast, which
/// Wi-Fi sends at its slowest rate and every device wakes for, is a small part of the air. A
/// /24 is asked in two minutes of the default twenty. However many networks, it is never
/// faster than [`PACE`], and it ends long before the next.
pub fn sweep_gap(rediscover: std::time::Duration, questions: usize) -> std::time::Duration {
    let questions = u32::try_from(questions.max(1)).unwrap_or(u32::MAX);
    (rediscover / SPREAD / questions).clamp(PACE, SLOWEST)
}

/// The questions of a sweep waiting to go out, each [`sweep_gap`] after the last.
#[cfg_attr(
    not(any(test, target_os = "linux", target_vendor = "apple")),
    allow(dead_code, reason = "only these systems sweep")
)]
pub(crate) struct Sweeping<T> {
    waiting: std::collections::VecDeque<T>,
    rediscover: std::time::Duration,
    gap: std::time::Duration,
    next: tokio::time::Instant,
}

// Not of `test` too, as the struct's: the tests of the other systems leave `clear`, which a
// sweep alone calls.
#[cfg_attr(
    not(any(target_os = "linux", target_vendor = "apple")),
    allow(dead_code, reason = "only these systems sweep")
)]
impl<T> Sweeping<T> {
    pub(crate) fn new(rediscover: std::time::Duration) -> Self {
        Self {
            waiting: std::collections::VecDeque::new(),
            rediscover,
            gap: PACE,
            next: tokio::time::Instant::now(),
        }
    }

    /// Adds questions, and spreads all that wait over the sweep's time again. A sweep that
    /// had ended starts at once.
    pub(crate) fn extend(&mut self, questions: impl IntoIterator<Item = T>) {
        if self.waiting.is_empty() {
            self.next = tokio::time::Instant::now();
        }
        self.waiting.extend(questions);
        self.gap = sweep_gap(self.rediscover, self.waiting.len());
    }

    pub(crate) fn clear(&mut self) {
        self.waiting.clear();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Waits for the time of the next question.
    pub(crate) async fn due(&self) {
        tokio::time::sleep_until(self.next).await;
    }

    /// The next question, if its time came.
    pub(crate) fn pop(&mut self) -> Option<T> {
        let now = tokio::time::Instant::now();
        if now < self.next {
            return None;
        }
        let question = self.waiting.pop_front()?;
        self.next = now + self.gap;
        Some(question)
    }

    /// Puts back a question that could not go yet, to try again after [`PACE`].
    pub(crate) fn put_back(&mut self, question: T) {
        self.waiting.push_front(question);
        self.next = tokio::time::Instant::now() + PACE;
    }
}

/// The address the link asks about `target` from: its own of the network `target` is in.
pub fn source_for(link: &Link, target: Ipv4Addr) -> Option<Ipv4Addr> {
    networks(link)
        .find(|(own, prefix_len)| is_host_of(target, *own, *prefix_len))
        .map(|(own, _)| own)
}

/// The addresses asked for to find the hosts of the network of `own`: every other one of it,
/// or those around `own` when it has too many.
pub fn sweep(own: Ipv4Addr, prefix_len: u8) -> impl Iterator<Item = Ipv4Addr> {
    let prefix_len = prefix_len.min(32);
    let window = if prefix_len < WHOLE_NETWORK {
        AROUND
    } else {
        prefix_len
    };
    let first = own.to_bits() & mask(window);
    let last = first | !mask(window);
    (first..=last)
        .map(Ipv4Addr::from_bits)
        .filter(move |ip| is_host_of(*ip, own, prefix_len))
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) use worker::run;

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod worker {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::{mpsc, watch};
    use tokio::time::{Instant, MissedTickBehavior, interval, sleep};
    use tokio_util::sync::CancellationToken;
    use tracing::{debug, warn};

    use super::{Sweeping, interpret, networks, source_for, sweep};
    use crate::Mac;
    use crate::links::{Link, Swept};
    use crate::model::{Event, Protocol, Request};
    use crate::pace::{Budget, WAITING};
    use crate::run::Reports;
    use crate::sys::PacketSocket;
    use crate::traffic::Traffic;
    use crate::wire::arp::{BROADCAST, request};

    /// The time between two questions of the table, which comes paced already.
    const PACE: Duration = crate::arp::PACE;
    /// How many MACs a link is believed to show in a minute. Anyone can send frames from as
    /// many MACs as it likes: past this, a MAC not seen in that minute waits for the next.
    const NEW_MACS: usize = 1024;
    const MINUTE: Duration = Duration::from_secs(60);

    /// A question to send.
    pub(super) struct Question {
        index: u32,
        from_mac: Mac,
        from: Ipv4Addr,
        pub(super) target: Ipv4Addr,
        to: Mac,
    }

    /// Runs ARP on the interfaces `links` has, until `stop`.
    pub(crate) async fn run(
        socket: PacketSocket,
        mut links: watch::Receiver<Arc<Vec<Link>>>,
        reports: Reports,
        (traffic, budget): (Traffic, Budget),
        mut requests: mpsc::Receiver<Request>,
        rediscover: Duration,
        stop: CancellationToken,
    ) {
        // The addresses whose network was asked since the interface has them, or shortly before.
        let mut swept: Swept<(u32, Ipv4Addr, u8)> = Swept::default();
        // What the table asks, at the fastest pace, and the sweep, spread wider.
        let mut questions: VecDeque<Question> = VecDeque::new();
        let mut sweeping: Sweeping<Question> = Sweeping::new(rediscover);
        let mut seen: HashMap<u32, HashSet<Mac>> = HashMap::new();
        let mut seen_since = Instant::now();
        let mut again = interval(rediscover);
        again.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut pace = interval(PACE);
        pace.set_missed_tick_behavior(MissedTickBehavior::Delay);
        follow(&socket, &links.borrow());
        loop {
            let current = Arc::clone(&links.borrow());
            tokio::select! {
                () = stop.cancelled() => return,
                frame = socket.receive() => match frame {
                    Ok(frame) => {
                        let Some(link) = current.iter().find(|l| l.index == frame.index) else { continue };
                        traffic.received(Some(&link.interface), Protocol::Arp);
                        let Some(event) = interpret(&frame.data, frame.from, link) else { continue };
                        // A claim of this machine's address is the guard's: the table makes no host of it.
                        if matches!(event, Event::OwnClaimed(_)) {
                            reports.tell(event).await;
                            continue;
                        }
                        if seen_since.elapsed() >= MINUTE {
                            seen.clear();
                            seen_since = Instant::now();
                        }
                        let macs = seen.entry(link.index).or_default();
                        if let Event::Seen(sighting) = &event
                            && (macs.len() < NEW_MACS || macs.contains(&sighting.mac))
                        {
                            macs.insert(sighting.mac);
                            reports.tell(event).await;
                        }
                    }
                    Err(error) => {
                        warn!(%error, "discovery: reading ARP failed: it is tried again in a second");
                        sleep(Duration::from_secs(1)).await;
                    }
                },
                // The links as they are now: a request can come with a change of them.
                request = requests.recv() => match request {
                    Some(request) => ask(&mut questions, &links.borrow(), request),
                    None => return,
                },
                changed = links.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let current = Arc::clone(&links.borrow_and_update());
                    follow(&socket, &current);
                    let now: HashSet<(u32, Ipv4Addr, u8)> = sources(&current).map(|(link, own, len)| (link.index, own, len)).collect();
                    swept.keep(|network| now.contains(network), Instant::now());
                    for (link, own, prefix_len) in sources(&current) {
                        if swept.first((link.index, own, prefix_len), Instant::now()) {
                            ask_all(&mut sweeping, link, own, prefix_len);
                        }
                    }
                }
                _ = again.tick() => {
                    // What is still to ask of the last time is of networks asked again now.
                    sweeping.clear();
                    for (link, own, prefix_len) in sources(&current) {
                        swept.mark((link.index, own, prefix_len), Instant::now());
                        ask_all(&mut sweeping, link, own, prefix_len);
                    }
                }
                _ = pace.tick(), if !questions.is_empty() => {
                    let Some(question) = questions.pop_front() else { continue };
                    // The interface had its share: the question waits for the next turn.
                    if budget.try_take(question.index).is_err() {
                        questions.push_front(question);
                        continue;
                    }
                    send(&socket, &traffic, &current, &question).await;
                }
                () = sweeping.due(), if !sweeping.is_empty() => {
                    let Some(question) = sweeping.pop() else { continue };
                    if budget.try_take(question.index).is_err() {
                        sweeping.put_back(question);
                        continue;
                    }
                    send(&socket, &traffic, &current, &question).await;
                }
            }
        }
    }

    /// Has the socket take the frames of the links, and says of which it can't.
    fn follow(socket: &PacketSocket, links: &[Link]) {
        for (on, error) in socket.follow(links) {
            warn!(%error, %on, "discovery: ARP can't be heard on {on}: its IPv4 hosts are not found");
        }
    }

    fn sources(links: &[Link]) -> impl Iterator<Item = (&Link, Ipv4Addr, u8)> {
        links.iter().flat_map(|link| {
            networks(link)
                .filter(|(own, _)| !own.is_link_local())
                .map(move |(own, prefix_len)| (link, own, prefix_len))
        })
    }

    async fn send(socket: &PacketSocket, traffic: &Traffic, links: &[Link], question: &Question) {
        let packet = request(question.from_mac, question.from, question.target);
        if let Some(link) = links.iter().find(|l| l.index == question.index) {
            traffic.sent(Some(&link.interface), Protocol::Arp);
        }
        if let Err(error) = socket.send(&packet, question.index, question.to).await {
            debug!(%error, target = %question.target, "discovery: the ARP question was not sent");
        }
    }

    fn ask_all(questions: &mut Sweeping<Question>, link: &Link, own: Ipv4Addr, prefix_len: u8) {
        questions.extend(sweep(own, prefix_len).map(|target| Question {
            index: link.index,
            from_mac: link.mac,
            from: own,
            target,
            to: BROADCAST,
        }));
    }

    /// Asks what the table wants to know, before the questions of a sweep: whether a host
    /// still has an address, of the host alone, or which MAC has an address, of every host.
    ///
    /// No more than [`WAITING`] wait: past them the oldest are dropped, as the pacer drops what
    /// it has no room for. An address not asked again expires on time.
    pub(super) fn ask(questions: &mut VecDeque<Question>, links: &[Link], request: Request) {
        let (target, to, on) = match request {
            Request::Probe {
                mac,
                ip: IpAddr::V4(ip),
                on,
            } => (ip, mac, on),
            Request::Resolve {
                ip: IpAddr::V4(ip),
                on,
            } => (ip, BROADCAST, vec![on]),
            Request::Probe { .. } | Request::Resolve { .. } => return,
        };
        for link in links.iter().filter(|l| on.contains(&l.interface)) {
            if let Some(from) = source_for(link, target) {
                questions.push_front(Question {
                    index: link.index,
                    from_mac: link.mac,
                    from,
                    target,
                    to,
                });
            }
        }
        questions.truncate(WAITING);
    }
}

/// IPv4 on a system without packet sockets: the kernel is made to ask for each address, by a
/// datagram sent to it, and its own table is read for the answers.
#[cfg(target_vendor = "apple")]
pub(crate) mod by_kernel {
    use std::collections::{HashSet, VecDeque};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::net::UdpSocket;
    use tokio::sync::{mpsc, watch};
    use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};
    use tokio_util::sync::CancellationToken;
    use tracing::warn;

    use super::{Sweeping, is_host_of, networks, sweep};
    use crate::links::{Link, Swept};
    use crate::model::{Event, Listing, Origin, Protocol, Reporter, Request, Sighting};
    use crate::pace::Budget;
    use crate::run::Reports;
    use crate::traffic::Traffic;

    const PACE: Duration = crate::arp::PACE;
    /// The port of the service that discards what it gets: nothing listens there, and the
    /// datagram is only sent so that the kernel looks for its host.
    const DISCARD: u16 = 9;
    /// How long the kernel is given to get its answers before its table is read.
    const SETTLE: Duration = Duration::from_secs(3);

    /// Finds the IPv4 hosts of the interfaces `links` has, until `stop`.
    ///
    /// The system's table doesn't tell when an entry was last confirmed, and keeps one for
    /// some twenty minutes: a host that left is seen for that long after.
    pub(crate) async fn run(
        mut links: watch::Receiver<Arc<Vec<Link>>>,
        reports: Reports,
        (traffic, budget): (Traffic, Budget),
        mut requests: mpsc::Receiver<Request>,
        rediscover: Duration,
        stop: CancellationToken,
    ) {
        let socket = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(socket) => socket,
            Err(error) => {
                warn!(%error, "discovery: no socket over IPv4: its addresses are not found");
                return;
            }
        };
        let mut swept: Swept<(u32, Ipv4Addr, u8)> = Swept::default();
        // What the table asks, at the fastest pace, and the sweep, spread wider.
        let mut targets: VecDeque<Ipv4Addr> = VecDeque::new();
        let mut sweeping: Sweeping<Ipv4Addr> = Sweeping::new(rediscover);
        let mut read_at: Option<Instant> = None;
        // Whether the log already said that the system tells no MAC.
        let mut told = false;
        let mut again = interval(rediscover);
        again.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut pace = interval(PACE);
        pace.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let current = Arc::clone(&links.borrow());
            tokio::select! {
                () = stop.cancelled() => return,
                request = requests.recv() => match request {
                    Some(Request::Probe { ip: IpAddr::V4(ip), .. } | Request::Resolve { ip: IpAddr::V4(ip), .. }) => {
                        targets.push_front(ip);
                        targets.truncate(crate::pace::WAITING);
                    }
                    Some(_) => {}
                    None => return,
                },
                changed = links.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let current = Arc::clone(&links.borrow_and_update());
                    let now: HashSet<_> = sources(&current).collect();
                    swept.keep(|network| now.contains(network), Instant::now());
                    for network in now {
                        if swept.first(network, Instant::now()) {
                            sweeping.extend(sweep(network.1, network.2));
                        }
                    }
                }
                _ = again.tick() => {
                    sweeping.clear();
                    for network in sources(&current) {
                        swept.mark(network, Instant::now());
                        sweeping.extend(sweep(network.1, network.2));
                    }
                }
                _ = pace.tick(), if !targets.is_empty() => {
                    if let Some(target) = targets.pop_front()
                        && !poke(&socket, &traffic, &budget, &current, target).await
                    {
                        targets.push_front(target);
                        continue;
                    }
                    // A long sweep is read as it goes, and not only at its end.
                    if targets.is_empty() || read_at.is_none() {
                        read_at = Some(Instant::now() + SETTLE);
                    }
                }
                () = sweeping.due(), if !sweeping.is_empty() => {
                    if let Some(target) = sweeping.pop()
                        && !poke(&socket, &traffic, &budget, &current, target).await
                    {
                        sweeping.put_back(target);
                        continue;
                    }
                    if sweeping.is_empty() || read_at.is_none() {
                        read_at = Some(Instant::now() + SETTLE);
                    }
                }
                () = async { match read_at { Some(at) => sleep_until(at).await, None => std::future::pending().await } } => {
                    let waiting = !targets.is_empty() || !sweeping.is_empty();
                    read_at = waiting.then(|| Instant::now() + SETTLE);
                    let events = table(&current).await;
                    if events.is_empty() && !waiting && !told {
                        told = true;
                        warn!("discovery.ipv4: the system tells this program the MAC of no IPv4 host. macOS gives them to root, and to a program signed by a developer it knows, and to no other: run ipv6ddns as root to find the IPv4 addresses of the network");
                    }
                    for event in events {
                        reports.tell(event).await;
                    }
                }
            }
        }
    }

    /// Makes the kernel ask over ARP for `target`, on the link of the target, and returns
    /// whether it was sent: not when the interface had its share.
    async fn poke(
        socket: &UdpSocket,
        traffic: &Traffic,
        budget: &Budget,
        links: &[Link],
        target: Ipv4Addr,
    ) -> bool {
        let on = links
            .iter()
            .find(|link| networks(link).any(|(own, len)| is_host_of(target, own, len)));
        if let Some(link) = on
            && budget.try_take(link.index).is_err()
        {
            return false;
        }
        traffic.sent(on.map(|link| &link.interface), Protocol::Arp);
        // What fails is a host the kernel has no way to: nothing to find.
        let _ = socket
            .send_to(&[0], SocketAddr::new(IpAddr::V4(target), DISCARD))
            .await;
        true
    }

    fn sources(links: &[Link]) -> impl Iterator<Item = (u32, Ipv4Addr, u8)> {
        links.iter().flat_map(|link| {
            networks(link)
                .filter(|(own, _)| !own.is_link_local())
                .map(move |(own, prefix_len)| (link.index, own, prefix_len))
        })
    }

    /// The hosts of the system's table that are of a network of a link.
    async fn table(links: &[Link]) -> Vec<Event> {
        let Ok(table) = crate::sys::neighbors(false).await else {
            return Vec::new();
        };
        table
            .into_iter()
            .filter_map(|entry| {
                let link = links
                    .iter()
                    .find(|link| link.interface.name() == entry.on)?;
                let IpAddr::V4(ip) = entry.ip else {
                    return None;
                };
                let of_the_link = networks(link).any(|(own, len)| is_host_of(ip, own, len));
                if !of_the_link || !entry.confirmed || entry.mac == link.mac {
                    return None;
                }
                let origin = Origin::Reported {
                    by: Reporter::kernel(),
                    from: Listing::Neighbors,
                    on: Some(link.interface.clone()),
                };
                Some(Event::Seen(Sighting::now(entry.mac, entry.ip, origin)))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Interface;
    fn mac(last: u8) -> Mac {
        Mac::new([2, 0, 0, 0, 0, last])
    }

    fn v4(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn link() -> Link {
        Link {
            index: 2,
            temporary: Vec::new(),
            interface: Interface::new("eth0"),
            mac: mac(1),
            addresses: vec![
                ("fe80::1".parse().unwrap(), 64),
                ("192.168.1.5".parse().unwrap(), 24),
            ],
        }
    }

    fn message(request: bool, sender: (Mac, &str), target: &str) -> [u8; 28] {
        Message {
            request,
            sender_mac: sender.0,
            sender_ip: v4(sender.1),
            target_mac: Mac::new([0; 6]),
            target_ip: v4(target),
        }
        .bytes()
    }

    fn told(data: &[u8], frame_from: Mac) -> Option<String> {
        interpret(data, frame_from, &link()).map(|event| match event {
            Event::Seen(s) => format!("seen {} at {} {}", s.ip, s.mac, s.origin),
            other => format!("{other:?}"),
        })
    }

    #[test]
    fn a_message_shows_its_sender() {
        assert_eq!(
            told(
                &message(true, (mac(9), "192.168.1.9"), "192.168.1.1"),
                mac(9)
            )
            .as_deref(),
            Some("seen 192.168.1.9 at 02:00:00:00:00:09 arp:heard on eth0")
        );
        assert_eq!(
            told(
                &message(false, (mac(9), "192.168.1.9"), "192.168.1.5"),
                mac(9)
            )
            .as_deref(),
            Some("seen 192.168.1.9 at 02:00:00:00:00:09 arp:answered on eth0")
        );
        assert_eq!(
            told(
                &message(true, (mac(9), "192.168.1.9"), "192.168.1.9"),
                mac(9)
            )
            .as_deref(),
            Some("seen 192.168.1.9 at 02:00:00:00:00:09 arp:announced on eth0")
        );
    }

    #[test]
    fn what_proves_no_host_is_nobodys() {
        let good = message(true, (mac(9), "192.168.1.9"), "192.168.1.1");
        assert_eq!(told(&good, mac(8)), None, "sent by another than it says");
        for (sender, why) in [
            ((mac(9), "0.0.0.0"), "it checks whether the address is free"),
            ((mac(9), "192.168.2.9"), "outside the networks of the link"),
            ((mac(9), "192.168.1.0"), "the network's own address"),
            ((mac(9), "192.168.1.255"), "the address of every host"),
            ((mac(1), "192.168.1.9"), "this machine's MAC"),
            (
                (Mac::new([1, 0, 0x5e, 0, 0, 1]), "192.168.1.9"),
                "a group's MAC",
            ),
            ((Mac::new([0; 6]), "192.168.1.9"), "no MAC"),
        ] {
            assert_eq!(
                told(&message(true, sender, "192.168.1.1"), sender.0),
                None,
                "{why}"
            );
        }
    }

    #[test]
    fn this_machines_address_from_another_mac_is_no_host_but_a_claim_for_the_guard() {
        let claim = message(true, (mac(9), "192.168.1.5"), "192.168.1.5");
        let link = link();
        let Some(Event::OwnClaimed(sighting)) = interpret(&claim, mac(9), &link) else {
            panic!("a claim");
        };
        assert_eq!(
            (sighting.mac, sighting.ip),
            (mac(9), "192.168.1.5".parse().unwrap())
        );
        // From this machine's own MAC: nothing.
        assert_eq!(
            told(
                &message(true, (mac(1), "192.168.1.5"), "192.168.1.5"),
                mac(1)
            ),
            None
        );
    }

    #[test]
    fn a_sweep_asks_for_every_other_host_of_the_network() {
        let all: Vec<_> = sweep(v4("192.168.1.5"), 24).collect();
        assert_eq!(all.len(), 253);
        assert_eq!(all.first(), Some(&v4("192.168.1.1")));
        assert_eq!(all.last(), Some(&v4("192.168.1.254")));
        assert!(!all.contains(&v4("192.168.1.5")));

        assert_eq!(
            sweep(v4("10.0.0.1"), 30).collect::<Vec<_>>(),
            [v4("10.0.0.2")]
        );
        assert_eq!(
            sweep(v4("10.0.0.1"), 31).collect::<Vec<_>>(),
            [v4("10.0.0.0")]
        );
        assert_eq!(sweep(v4("10.0.0.1"), 32).count(), 0);
        assert_eq!(sweep(v4("10.0.4.1"), 22).count(), 1021);
    }

    #[test]
    fn a_network_of_too_many_addresses_is_asked_around_this_machine() {
        let all: Vec<_> = sweep(v4("10.1.2.3"), 8).collect();
        assert_eq!(all.len(), 255, "the 256 around, without this machine's own");
        assert_eq!(
            all.first(),
            Some(&v4("10.1.2.0")),
            "a host's address, in a /8"
        );
        assert_eq!(all.last(), Some(&v4("10.1.2.255")));
        // At the start of the network, its own address is no host's.
        assert_eq!(sweep(v4("10.0.0.3"), 8).next(), Some(v4("10.0.0.1")));
    }

    #[test]
    fn no_sweep_asks_more_than_a_thousand_addresses_whatever_the_network() {
        for prefix_len in 0..=32 {
            let count = sweep(v4("10.1.2.3"), prefix_len).count();
            assert!(count <= 1022, "/{prefix_len}: {count}");
        }
    }

    #[test]
    fn a_sweep_is_spread_over_a_tenth_of_rediscover_and_bounded() {
        use std::time::Duration;
        let twenty_minutes = Duration::from_secs(1200);
        // A /24 in two minutes, not in two and a half seconds.
        assert_eq!(
            sweep_gap(twenty_minutes, 253),
            Duration::from_secs(120) / 253
        );
        // A small network is asked no slower than a question a second.
        assert_eq!(sweep_gap(twenty_minutes, 2), Duration::from_secs(1));
        // Many large networks no faster than a hundred a second.
        assert_eq!(sweep_gap(twenty_minutes, 100_000), PACE);
        assert_eq!(sweep_gap(Duration::from_secs(60), 2000), PACE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sweep_goes_out_each_gap_and_ends_before_the_next() {
        use std::time::Duration;

        use tokio::time::Instant;
        let rediscover = Duration::from_secs(1200);
        let mut sweeping = Sweeping::new(rediscover);
        sweeping.extend(sweep(v4("192.168.1.5"), 24));
        let began = Instant::now();
        let mut sent = Vec::new();
        while !sweeping.is_empty() {
            sweeping.due().await;
            if let Some(target) = sweeping.pop() {
                sent.push((began.elapsed(), target));
            }
        }
        assert_eq!(sent.len(), 253);
        assert_eq!(sent[0].0, Duration::ZERO, "it starts at once");
        let last = sent[252].0;
        assert!(
            last >= Duration::from_secs(119) && last <= Duration::from_secs(120),
            "{last:?}"
        );
        // Each a gap after the last.
        let gaps = sent.windows(2).map(|w| w[1].0 - w[0].0);
        assert!(
            gaps.into_iter()
                .all(|gap| gap >= Duration::from_millis(470))
        );

        // One that could not go is tried again after the fastest pace.
        sweeping.extend([v4("192.168.1.9"), v4("192.168.1.10")]);
        let first = sweeping.pop().unwrap();
        sweeping.put_back(first);
        assert!(sweeping.pop().is_none(), "not before its time");
        sweeping.due().await;
        assert_eq!(sweeping.pop(), Some(v4("192.168.1.9")));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    fn the_questions_that_wait_are_bounded_and_the_newest_go_first() {
        let mut questions = std::collections::VecDeque::new();
        for i in 0..10_000u32 {
            let ip = Ipv4Addr::from(u32::from(v4("192.168.1.0")) + 1 + i % 250);
            let on = Interface::new("eth0");
            worker::ask(
                &mut questions,
                &[link()],
                crate::model::Request::Resolve { ip: ip.into(), on },
            );
        }
        assert_eq!(questions.len(), crate::pace::WAITING);
        assert_eq!(questions[0].target, v4("192.168.1.250"));
    }

    #[test]
    fn a_question_is_asked_from_the_network_of_its_target() {
        assert_eq!(
            source_for(&link(), v4("192.168.1.9")),
            Some(v4("192.168.1.5"))
        );
        assert_eq!(source_for(&link(), v4("192.168.2.9")), None);
    }
}
