use hickory_proto::op::{MessageType, Query};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, TSigner};
use tokio::sync::watch;

use super::testing::Kept;
use super::*;

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap()
}

/// A message with that operation about a zone or name, signed as a client signs it.
fn signed(
    operation: OpCode,
    about: &str,
    kind: RecordType,
    changes: Vec<Record>,
    key: &str,
    secret: &[u8],
) -> Vec<u8> {
    use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
    let mut message = Message::new(77, MessageType::Query, operation);
    message.add_query(Query::query(name(about), kind));
    message.authorities = changes;
    let signer = TSigner::new(secret.to_vec(), TsigAlgorithm::HmacSha256, name(key), 300).unwrap();
    let (record, _) = signer.sign_message(&message, seconds_now()).unwrap();
    message.set_signature(record);
    message.to_vec().unwrap()
}

fn add(owner: &str, data: RData) -> Record {
    Record::from_rdata(name(owner), 300, data)
}

fn delete(owner: &str, kind: RecordType) -> Record {
    let mut record = Record::from_rdata(name(owner), 0, RData::Update0(kind));
    record.dns_class = DNSClass::ANY;
    record
}

fn text(value: &str) -> RData {
    RData::TXT(TXT::try_new([value.as_bytes().to_vec()].into_iter()).unwrap())
}

/// What a message resulted in: its reply's code, its records, and whether it is signed.
async fn send(updates: &Updates, bytes: &[u8], client: &str, signable: bool) -> String {
    let message = Message::from_vec(bytes).unwrap();
    match updates
        .handle(
            bytes,
            &message,
            client.parse().unwrap(),
            signable,
            true,
            None,
        )
        .await
    {
        Handled::No => "as any other".to_string(),
        Handled::Sign(..) => "as any other, signed".to_string(),
        Handled::Reply(reply) => {
            let reply = Message::from_vec(&reply).unwrap();
            let records: Vec<String> = reply
                .answers
                .iter()
                .chain(&reply.authorities)
                .map(|record| format!("{} {}", record.record_type(), record.name))
                .collect();
            format!(
                "{:?}{} [{}]",
                reply.metadata.response_code,
                if reply.signature.is_some() {
                    " signed"
                } else {
                    ""
                },
                records.join(", ")
            )
        }
    }
}

/// The test's challenge file, in a folder of its own.
fn kept_in(of: &str) -> PathBuf {
    let folder =
        std::env::temp_dir().join(format!("ipv6ddns-challenges-{of}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder.join("challenges-home,nas,public.json")
}

fn challenges(provider: &Arc<Kept>, of: &str) -> Updates {
    challenges_kept(provider, Written::new(kept_in(of), "public", EXPIRY))
}

fn challenges_kept(provider: &Arc<Kept>, written: Arc<Written>) -> Updates {
    let grant = Grant::Challenges {
        zone: "public".into(),
        spelled: vec!["nas.lan".into(), "*.lan".into()],
        provider: Arc::clone(provider) as Arc<dyn Provider>,
        resolved: tokio::sync::OnceCell::new(),
        written,
    };
    let allow: Allow = Arc::new(vec!["192.168.1.0/24".parse().unwrap()].into());
    Updates {
        keys: vec![KeyAtWork::new("nas", SECRET.to_vec(), Some(allow), vec![grant]).unwrap()],
        allow: None,
    }
}

#[tokio::test]
async fn a_keys_allow_is_its_own_else_that_of_updates_else_the_resolvers() {
    let provider = Arc::new(Kept::default());
    let mut updates = challenges(&provider, "allow");
    let soa = signed(
        OpCode::Query,
        "_acme-challenge.nas.lan.example.com.",
        RecordType::SOA,
        vec![],
        "nas.",
        SECRET,
    );
    let message = Message::from_vec(&soa).unwrap();
    // Whether a client may use the key, and whether the resolver answers it.
    let used = async |updates: &Updates, client: &str, of_resolver: bool| match updates
        .handle(
            &soa,
            &message,
            client.parse().unwrap(),
            true,
            of_resolver,
            None,
        )
        .await
    {
        Handled::Reply(reply) => {
            Message::from_vec(&reply).unwrap().metadata.response_code != ResponseCode::Refused
        }
        _ => true,
    };
    // The key's own: wider than the resolver's, and narrower.
    assert!(used(&updates, "192.168.1.9", false).await);
    assert!(!used(&updates, "10.0.0.9", true).await);
    // Without it, the one from updates.
    updates.keys[0].allow = None;
    updates.allow = Some(Arc::new(vec!["10.0.0.0/8".parse().unwrap()].into()));
    assert!(used(&updates, "10.0.0.9", false).await);
    assert!(!used(&updates, "192.168.1.9", true).await);
    // Without either, the resolver's.
    updates.allow = None;
    assert!(used(&updates, "192.168.1.9", true).await);
    assert!(!used(&updates, "192.168.1.9", false).await);
    let _ = std::fs::remove_dir_all(kept_in("allow").parent().unwrap());
}

#[tokio::test]
async fn a_challenge_is_written_at_the_provider_before_it_is_answered() {
    let provider = Arc::new(Kept::default());
    let updates = challenges(&provider, "written");
    let challenge = "_acme-challenge.nas.lan.example.com.";
    let lan = "192.168.1.9";
    let update = |changes: Vec<Record>| {
        signed(
            OpCode::Update,
            "example.com.",
            RecordType::SOA,
            changes,
            "nas.",
            SECRET,
        )
    };

    // The client finds the zone first, with signed queries.
    let soa = |about: &str| {
        signed(
            OpCode::Query,
            about,
            RecordType::SOA,
            vec![],
            "nas.",
            SECRET,
        )
    };
    assert_eq!(
        send(&updates, &soa(challenge), lan, true).await,
        "NoError signed [SOA example.com.]",
        "no data, with the zone's SOA"
    );
    assert_eq!(
        send(&updates, &soa("lan.example.com."), lan, true).await,
        "NoError signed [SOA example.com.]",
        "a name between"
    );
    assert_eq!(
        send(&updates, &soa("example.com."), lan, true).await,
        "NoError signed [SOA example.com.]"
    );
    assert_eq!(
        send(&updates, &soa("www.example.com."), lan, true).await,
        "as any other, signed",
        "a name that is not the key's"
    );

    assert_eq!(
        send(
            &updates,
            &update(vec![add(challenge, text("token-1"))]),
            lan,
            true
        )
        .await,
        "NoError signed []"
    );
    assert_eq!(
        send(
            &updates,
            &update(vec![add(
                "_ACME-challenge.nas.lan.example.com.",
                text("token-2")
            )]),
            lan,
            true
        )
        .await,
        "NoError signed []"
    );
    let written = |provider: &Kept| {
        provider
            .texts
            .lock()
            .unwrap()
            .get("_acme-challenge.nas.lan.example.com")
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        written(&provider),
        ["token-1", "token-2"],
        "both of a certificate with two names of one challenge"
    );
    let txt = signed(
        OpCode::Query,
        challenge,
        RecordType::TXT,
        vec![],
        "nas.",
        SECRET,
    );
    assert_eq!(
        send(&updates, &txt, lan, true).await,
        format!("NoError signed [TXT {challenge}, TXT {challenge}]")
    );

    // The provider fails: nothing changed, on either side.
    *provider.fails.lock().unwrap() = true;
    assert_eq!(
        send(
            &updates,
            &update(vec![delete(challenge, RecordType::TXT)]),
            lan,
            true
        )
        .await,
        "ServFail signed []"
    );
    assert_eq!(
        send(&updates, &txt, lan, true).await.matches("TXT").count(),
        2
    );
    *provider.fails.lock().unwrap() = false;
    assert_eq!(
        send(
            &updates,
            &update(vec![delete(challenge, RecordType::TXT)]),
            lan,
            true
        )
        .await,
        "NoError signed []"
    );
    assert!(written(&provider).is_empty());
    assert_eq!(updates.status()["nas"]["applied"], 3);
}

fn update_of(changes: Vec<Record>) -> Vec<u8> {
    signed(
        OpCode::Update,
        "example.com.",
        RecordType::SOA,
        changes,
        "nas.",
        SECRET,
    )
}

#[tokio::test]
async fn challenges_of_two_names_of_which_one_fails_put_back_the_other() {
    let provider = Arc::new(Kept::default());
    let file = kept_in("rollback");
    let updates = challenges_kept(&provider, Written::new(file.clone(), "public", EXPIRY));
    let (lan, nas) = (
        "_acme-challenge.lan.example.com",
        "_acme-challenge.nas.lan.example.com",
    );
    let lan_dot = format!("{lan}.");
    let nas_dot = format!("{nas}.");
    let both =
        |value: &str| update_of(vec![add(&lan_dot, text(value)), add(&nas_dot, text(value))]);
    assert_eq!(
        send(&updates, &both("old"), "192.168.1.9", true).await,
        "NoError signed []"
    );

    // The first is written and the second fails: the first is restored.
    *provider.fails_at.lock().unwrap() = Some(nas.to_string());
    assert_eq!(
        send(&updates, &both("new"), "192.168.1.9", true).await,
        "ServFail signed []"
    );
    assert_eq!(provider.of(lan), ["old"]);
    assert_eq!(provider.of(nas), ["old"]);
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(!kept.contains("new"), "{kept}");

    // Names that had nothing have nothing again.
    *provider.fails_at.lock().unwrap() = None;
    let removed = update_of(vec![
        delete(&lan_dot, RecordType::TXT),
        delete(&nas_dot, RecordType::TXT),
    ]);
    assert_eq!(
        send(&updates, &removed, "192.168.1.9", true).await,
        "NoError signed []"
    );
    assert!(!file.exists(), "the file of none is removed");
    *provider.fails_at.lock().unwrap() = Some(nas.to_string());
    assert_eq!(
        send(&updates, &both("new"), "192.168.1.9", true).await,
        "ServFail signed []"
    );
    assert!(provider.of(lan).is_empty());
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[tokio::test]
async fn a_challenge_its_client_left_is_removed_after_its_time_a_restart_between_or_not() {
    let provider = Arc::new(Kept::default());
    let file = kept_in("expiry");
    let nas = "_acme-challenge.nas.lan.example.com";
    let stop = CancellationToken::new();
    let start = |expiry: Duration| {
        let updates = challenges_kept(&provider, Written::new(file.clone(), "public", expiry));
        for task in updates.keys[0].expiries(&stop) {
            tokio::spawn(task);
        }
        updates
    };
    let soon = |what: &'static str| {
        let provider = Arc::clone(&provider);
        async move {
            tokio::time::timeout(Duration::from_secs(10), async {
                while !provider.of(nas).is_empty() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{what}: the challenge is still there"));
        }
    };

    // Within the run: an update the client never undoes.
    let updates = start(Duration::from_secs(1));
    let left = update_of(vec![add(&format!("{nas}."), text("token"))]);
    assert_eq!(
        send(&updates, &left, "192.168.1.9", true).await,
        "NoError signed []"
    );
    assert_eq!(provider.of(nas), ["token"]);
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(kept.contains("token"), "{kept}");
    soon("within the run").await;
    assert!(!file.exists(), "the file of none is removed");
    let txt = signed(
        OpCode::Query,
        &format!("{nas}."),
        RecordType::TXT,
        vec![],
        "nas.",
        SECRET,
    );
    assert_eq!(
        send(&updates, &txt, "192.168.1.9", true).await,
        "NoError signed [SOA example.com.]",
        "nor is it answered"
    );

    // Across a restart: what a previous run wrote an hour or more ago.
    assert_eq!(
        send(&updates, &left, "192.168.1.9", true).await,
        "NoError signed []"
    );
    drop(updates);
    let mut kept: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    kept["names"][&format!("{nas}.")]["token"] = json!(seconds_now() - 7200);
    std::fs::write(&file, kept.to_string()).unwrap();
    let updates = challenges_kept(&provider, Written::new(file.clone(), "public", EXPIRY));
    assert_eq!(
        send(&updates, &txt, "192.168.1.9", true).await,
        format!("NoError signed [TXT {nas}.]"),
        "what the run before wrote is the key's"
    );
    assert_eq!(provider.of(nas), ["token"]);
    for task in updates.keys[0].expiries(&stop) {
        tokio::spawn(task);
    }
    soon("after a restart").await;
    assert!(!file.exists());
    stop.cancel();
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

/// Waits until the provider has those values at the name, or panics after a while.
async fn comes_to(provider: &Kept, at: &str, values: &[&str], what: &str) {
    let mut has = provider.of(at);
    for _ in 0..200 {
        if has == values {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        has = provider.of(at);
    }
    panic!("{what}: the provider has {has:?}, not {values:?}");
}

#[tokio::test]
async fn an_expiry_removes_the_values_that_are_due_and_leaves_the_later_ones() {
    let at = "_acme-challenge.nas.example.com";
    let owner = name(&format!("{at}."));
    let provider = Arc::new(Kept::default());
    provider.texts.lock().unwrap().insert(
        at.to_string(),
        ["old", "new"].map(String::from).into_iter().collect(),
    );
    let file = kept_in("due");
    let written = Written::new(file.clone(), "public", Duration::from_secs(2));
    let now = seconds_now();
    let one = |value: &str| BTreeSet::from([value.to_string()]);
    written.note(
        &owner,
        &BTreeSet::new(),
        &one("old"),
        &BTreeSet::new(),
        false,
        now - 2,
    );
    written.note(
        &owner,
        &one("old"),
        &["old", "new"].map(String::from).into(),
        &BTreeSet::new(),
        false,
        now,
    );
    let stop = CancellationToken::new();
    let task = tokio::spawn(Arc::clone(&written).expire(
        "nas".into(),
        Arc::clone(&provider) as Arc<dyn Provider>,
        stop.clone(),
    ));
    comes_to(&provider, at, &["new"], "the older value is due").await;
    assert_eq!(written.values(&owner), one("new"));
    comes_to(&provider, at, &[], "then the later one").await;
    assert!(!file.exists(), "the file of none is removed");
    stop.cancel();
    task.await.unwrap();
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[test]
fn a_clock_behind_the_files_times_holds_no_removal_past_its_expiry() {
    let written = Written::new(PathBuf::from("unused.json"), "public", EXPIRY);
    let owner = name("_acme-challenge.nas.example.com.");
    let now = seconds_now();
    assert_eq!(written.wait(now), None, "nothing to remove");
    let one = |value: &str| BTreeSet::from([value.to_string()]);
    let none = BTreeSet::new();
    // Added ten years after now, as a start before NTP reads the file.
    let ahead = now + 10 * 365 * 86_400;
    written.note(&owner, &none, &one("later"), &none, false, ahead);
    assert_eq!(
        written.wait(now),
        Some(EXPIRY),
        "looked at again after its expiry, not in ten years"
    );
    written.note(&owner, &one("later"), &one("due"), &none, false, now - 10);
    assert_eq!(written.wait(now), Some(EXPIRY - Duration::from_secs(10)));
}

#[tokio::test]
async fn a_challenge_sent_again_starts_its_time_again() {
    let provider = Arc::new(Kept::default());
    let file = kept_in("again");
    let written = Written::new(file.clone(), "public", EXPIRY);
    let updates = challenges_kept(&provider, Arc::clone(&written));
    let nas = "_acme-challenge.nas.lan.example.com.";
    let owner = name(nas);
    let sent = update_of(vec![add(nas, text("token"))]);
    assert_eq!(
        send(&updates, &sent, "192.168.1.9", true).await,
        "NoError signed []"
    );
    let long_ago = seconds_now() - 3590;
    *written
        .added()
        .get_mut(&owner)
        .unwrap()
        .get_mut("token")
        .unwrap() = long_ago;
    assert_eq!(
        send(&updates, &sent, "192.168.1.9", true).await,
        "NoError signed []"
    );
    assert!(written.added()[&owner]["token"] > long_ago);
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[tokio::test]
async fn a_value_written_again_while_its_removal_waited_stays() {
    let at = "_acme-challenge.nas.example.com";
    let owner = name(&format!("{at}."));
    let provider = Arc::new(Kept::default());
    let token = BTreeSet::from(["token".to_string()]);
    provider
        .texts
        .lock()
        .unwrap()
        .insert(at.to_string(), token.clone());
    let file = kept_in("again-waited");
    let written = Written::new(file.clone(), "public", Duration::from_secs(10));
    let none = BTreeSet::new();
    written.note(&owner, &none, &token, &none, false, seconds_now() - 10);
    // An update holds the lock: the due removal waits for it.
    let held = TEXTS.lock().await;
    let stop = CancellationToken::new();
    let task = tokio::spawn(Arc::clone(&written).expire(
        "nas".into(),
        Arc::clone(&provider) as Arc<dyn Provider>,
        stop.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Its client removes the value and writes it again, now.
    written.note(&owner, &token, &none, &none, false, seconds_now());
    written.note(&owner, &none, &token, &token, false, seconds_now());
    drop(held);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(provider.of(at), ["token"]);
    assert_eq!(written.values(&owner), token);
    stop.cancel();
    task.await.unwrap();
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[tokio::test]
async fn an_expiry_that_fails_is_tried_again_until_it_is_done_and_not_after_the_stop() {
    let at = "_acme-challenge.nas.example.com";
    let owner = name(&format!("{at}."));
    let provider = Arc::new(Kept::default());
    let token = BTreeSet::from(["token".to_string()]);
    provider
        .texts
        .lock()
        .unwrap()
        .insert(at.to_string(), token.clone());
    *provider.fails.lock().unwrap() = true;
    let file = kept_in("retried");
    let written = Written::new(file.clone(), "public", Duration::from_secs(1));
    written.note(
        &owner,
        &BTreeSet::new(),
        &token,
        &BTreeSet::new(),
        false,
        seconds_now() - 1,
    );
    let stop = CancellationToken::new();
    let task = tokio::spawn(Arc::clone(&written).expire(
        "nas".into(),
        Arc::clone(&provider) as Arc<dyn Provider>,
        stop.clone(),
    ));
    // Still failing after a retry or two: still the key's, still to be removed.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(provider.of(at), ["token"]);
    assert_eq!(written.values(&owner), token);
    *provider.fails.lock().unwrap() = false;
    comes_to(&provider, at, &[], "once the provider is back").await;
    assert!(written.values(&owner).is_empty());

    // After the stop, nothing is removed.
    stop.cancel();
    task.await.unwrap();
    written.note(
        &owner,
        &BTreeSet::new(),
        &token,
        &BTreeSet::new(),
        false,
        seconds_now() - 1,
    );
    provider
        .texts
        .lock()
        .unwrap()
        .insert(at.to_string(), token.clone());
    written.wake.notify_one();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(provider.of(at), ["token"], "a removal after the stop");
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[tokio::test]
async fn a_refusal_that_needs_no_key_is_told_once_a_client() {
    #[derive(Clone)]
    struct Writer(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let writer = Writer(Arc::default());
    let made = writer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || made.clone())
        .with_ansi(false)
        .finish();
    let _logged = tracing::subscriber::set_default(subscriber);
    let provider = Arc::new(Kept::default());
    let updates = challenges(&provider, "told-once");
    let mut unsigned = Message::new(1, MessageType::Query, OpCode::Update);
    unsigned.add_query(Query::query(name("example.com."), RecordType::SOA));
    let unsigned = unsigned.to_vec().unwrap();
    for client in ["192.0.2.71", "192.0.2.71", "192.0.2.71", "192.0.2.72"] {
        assert_eq!(send(&updates, &unsigned, client, true).await, "Refused []");
    }
    let log = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        log.matches("refused an unsigned update").count(),
        2,
        "{log}"
    );
}

#[cfg(unix)]
#[test]
fn the_names_file_is_its_owners_alone() {
    use std::os::unix::fs::PermissionsExt;
    let file = kept_in("names-mode");
    save_names(&file, &Names::default()).unwrap();
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[test]
fn a_file_of_challenges_that_is_not_one_stops_the_start() {
    let file = kept_in("broken");
    std::fs::write(
        &file,
        r#"{"zone": "public", "names": {"www.example.com.": {"t": 1}}}"#,
    )
    .unwrap();
    let error = Written::new(file.clone(), "public", EXPIRY)
        .load()
        .err()
        .unwrap();
    assert!(
        error.contains("www.example.com. isn't a challenge name. Remove the file"),
        "{error}"
    );
    std::fs::write(&file, "not json").unwrap();
    let error = Written::new(file.clone(), "public", EXPIRY)
        .load()
        .err()
        .unwrap();
    assert!(
        error.contains("isn't a challenge file written by ipv6ddns"),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

fn remove_value(owner: &str, value: &str) -> Record {
    let mut record = add(owner, text(value));
    record.dns_class = DNSClass::NONE;
    record.ttl = 0;
    record
}

#[tokio::test]
async fn two_writers_of_one_name_keep_each_others_values() {
    let provider = Arc::new(Kept::default());
    let nas = "_acme-challenge.nas.lan.example.com";
    let nas_dot = format!("{nas}.");
    let lan = "192.168.1.9";
    // Another writer's value, such as ipv6ddns's own certificate's, and one a previous run
    // wrote whose file is lost.
    provider.texts.lock().unwrap().insert(
        nas.to_string(),
        ["other".to_string(), "lost".to_string()].into(),
    );
    let updates = challenges(&provider, "two-writers");
    assert_eq!(
        send(
            &updates,
            &update_of(vec![add(&nas_dot, text("token"))]),
            lan,
            true
        )
        .await,
        "NoError signed []"
    );
    assert_eq!(provider.of(nas), ["lost", "other", "token"]);

    // The other writer adds and removes its own, as the built-in ACME does.
    let full: Fqdn = nas.parse().unwrap();
    let none = BTreeSet::new();
    let mine = BTreeSet::from(["mine".to_string()]);
    change_texts(provider.as_ref(), &full, &none, &mine, &none)
        .await
        .unwrap();
    assert_eq!(provider.of(nas), ["lost", "mine", "other", "token"]);
    change_texts(provider.as_ref(), &full, &none, &none, &mine)
        .await
        .unwrap();

    // A client deleting one value removes just that one.
    assert_eq!(
        send(
            &updates,
            &update_of(vec![remove_value(&nas_dot, "lost")]),
            lan,
            true
        )
        .await,
        "NoError signed []"
    );
    assert_eq!(provider.of(nas), ["other", "token"]);
    // Deleting all of the name's TXT records removes only those the key added.
    assert_eq!(
        send(
            &updates,
            &update_of(vec![delete(&nas_dot, RecordType::TXT)]),
            lan,
            true
        )
        .await,
        "NoError signed []"
    );
    assert_eq!(provider.of(nas), ["other"]);
    assert!(
        !kept_in("two-writers").exists(),
        "nothing the key added is left"
    );

    // A prerequisite is checked against what the provider has: the other's value is there.
    let mut prerequisite = Record::from_rdata(name(&nas_dot), 0, text("other"));
    prerequisite.dns_class = DNSClass::IN;
    let mut message = Message::from_vec(&update_of(vec![add(&nas_dot, text("t2"))])).unwrap();
    message.signature = None;
    message.answers = vec![prerequisite];
    let signer = TSigner::new(
        SECRET.to_vec(),
        hickory_proto::rr::rdata::tsig::TsigAlgorithm::HmacSha256,
        name("nas."),
        300,
    )
    .unwrap();
    let (record, _) = signer.sign_message(&message, seconds_now()).unwrap();
    message.set_signature(record);
    assert_eq!(
        send(&updates, &message.to_vec().unwrap(), lan, true).await,
        "NoError signed []"
    );
    assert_eq!(provider.of(nas), ["other", "t2"]);
    let _ = std::fs::remove_dir_all(kept_in("two-writers").parent().unwrap());
}

#[tokio::test]
async fn a_provider_that_cant_read_has_what_the_key_wrote() {
    let provider = Arc::new(Kept {
        blind: true,
        ..Kept::default()
    });
    let nas = "_acme-challenge.nas.lan.example.com";
    let nas_dot = format!("{nas}.");
    let updates = challenges(&provider, "blind");
    for value in ["a", "b"] {
        assert_eq!(
            send(
                &updates,
                &update_of(vec![add(&nas_dot, text(value))]),
                "192.168.1.9",
                true
            )
            .await,
            "NoError signed []"
        );
    }
    assert_eq!(provider.of(nas), ["a", "b"]);
    assert_eq!(
        send(
            &updates,
            &update_of(vec![remove_value(&nas_dot, "a")]),
            "192.168.1.9",
            true
        )
        .await,
        "NoError signed []"
    );
    assert_eq!(provider.of(nas), ["b"]);
    let _ = std::fs::remove_dir_all(kept_in("blind").parent().unwrap());
}

#[test]
fn a_permissions_file_is_of_its_names_and_not_of_its_place() {
    let state = Path::new("/var/lib/ipv6ddns");
    let names = |of: &[&str]| of.iter().map(ToString::to_string).collect::<Vec<_>>();
    let file = challenges_file(state, "lan", "nas", "public", &names(&["nas.lan", "*.lan"]));
    assert_eq!(
        file,
        challenges_file(
            state,
            "lan",
            "nas",
            "public",
            &names(&["*.lan", "NAS.lan."])
        ),
        "the same names, in another order or spelling"
    );
    assert_ne!(
        file,
        challenges_file(state, "lan", "nas", "public", &names(&["nas.lan"]))
    );
    let file = file.file_name().unwrap().to_string_lossy().into_owned();
    assert!(file.starts_with("challenges-lan,nas,public,"), "{file}");
    assert_eq!(
        file.len(),
        "challenges-lan,nas,public,".len() + 8 + ".json".len()
    );
}

#[tokio::test]
async fn the_files_no_permission_uses_are_removed_with_their_values() {
    let folder = kept_in("unused").parent().unwrap().to_path_buf();
    let provider = Arc::new(Kept::default());
    let nas = "_acme-challenge.nas.lan.example.com";
    provider.texts.lock().unwrap().insert(
        nas.to_string(),
        ["left".to_string(), "other".to_string()].into(),
    );
    let used = folder.join("challenges-lan,nas,public,00000000.json");
    let unused = folder.join("challenges-lan,old,public,11111111.json");
    let gone = folder.join("challenges-lan,old,removed,22222222.json");
    let older = folder.join("challenges-lan,nas,public.json");
    let shape =
        |zone: &str| json!({"zone": zone, "names": {format!("{nas}."): {"left": 1}}}).to_string();
    for file in [&used, &unused] {
        std::fs::write(file, shape("public")).unwrap();
    }
    std::fs::write(&gone, shape("removed")).unwrap();
    std::fs::write(&older, r#"{"names": {}}"#).unwrap();
    std::fs::write(folder.join("names-kea,lan.example.com.json"), "{}").unwrap();

    let zones = indexmap::IndexMap::from([(
        "public".to_string(),
        Arc::clone(&provider) as Arc<dyn Provider>,
    )]);
    remove_unused(folder.clone(), BTreeSet::from([used.clone()]), zones).await;
    assert!(used.exists());
    assert!(!unused.exists() && !gone.exists() && !older.exists());
    assert!(folder.join("names-kea,lan.example.com.json").exists());
    assert_eq!(provider.of(nas), ["other"], "its values alone are removed");
    let _ = std::fs::remove_dir_all(&folder);
}

#[tokio::test]
async fn what_a_key_may_not_do_is_refused_and_changes_nothing() {
    let provider = Arc::new(Kept::default());
    let updates = challenges(&provider, "refused");
    let lan = "192.168.1.9";
    let update = |zone: &str, changes: Vec<Record>, secret: &[u8]| {
        signed(
            OpCode::Update,
            zone,
            RecordType::SOA,
            changes,
            "nas.",
            secret,
        )
    };
    let good = update(
        "example.com.",
        vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
        SECRET,
    );

    assert_eq!(
        send(&updates, &good, "203.0.113.5", true).await,
        "Refused signed []",
        "from where the key may not be used"
    );
    assert_eq!(
        send(&updates, &good, lan, false).await,
        "Refused []",
        "over a transport whose signatures are not checked"
    );
    let other = update(
        "example.com.",
        vec![add("_acme-challenge.www.example.com.", text("t"))],
        SECRET,
    );
    assert_eq!(
        send(&updates, &other, lan, true).await,
        "Refused signed []",
        "a name of none of its permissions"
    );
    let address = update(
        "example.com.",
        vec![add(
            "_acme-challenge.nas.lan.example.com.",
            RData::A(A("192.0.2.1".parse().unwrap())),
        )],
        SECRET,
    );
    assert_eq!(
        send(&updates, &address, lan, true).await,
        "Refused signed []",
        "a type of none"
    );
    let zone = update(
        "lan.example.com.",
        vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
        SECRET,
    );
    assert_eq!(
        send(&updates, &zone, lan, true).await,
        "Refused signed []",
        "a zone of none"
    );
    let outside = update(
        "example.com.",
        vec![add("_acme-challenge.nas.example.org.", text("t"))],
        SECRET,
    );
    assert_eq!(
        send(&updates, &outside, lan, true).await,
        "NotZone signed []"
    );
    assert_eq!(
        send(
            &updates,
            &update(
                "example.com.",
                vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
                b"another-secret-of-thirty-two-byte"
            ),
            lan,
            true
        )
        .await,
        "NotAuth signed []"
    );
    let mut unsigned = Message::new(1, MessageType::Query, OpCode::Update);
    unsigned.add_query(Query::query(name("example.com."), RecordType::SOA));
    assert_eq!(
        send(&updates, &unsigned.to_vec().unwrap(), lan, true).await,
        "Refused []"
    );
    let mut query = Message::new(1, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(name("example.com."), RecordType::SOA));
    assert_eq!(
        send(&updates, &query.to_vec().unwrap(), lan, true).await,
        "as any other",
        "nothing changes for the rest of the network"
    );
    assert!(provider.texts.lock().unwrap().is_empty());

    // Past sixty challenge updates in a minute, a key is refused.
    for _ in 0..A_MINUTE {
        assert_eq!(send(&updates, &good, lan, true).await, "NoError signed []");
    }
    assert_eq!(send(&updates, &good, lan, true).await, "Refused signed []");
}

#[tokio::test]
async fn past_sixty_reads_of_a_challenge_in_a_minute_a_key_is_refused() {
    let provider = Arc::new(Kept::default());
    let updates = challenges(&provider, "reads");
    let txt = signed(
        OpCode::Query,
        "_acme-challenge.nas.lan.example.com.",
        RecordType::TXT,
        vec![],
        "nas.",
        SECRET,
    );
    for _ in 0..A_MINUTE {
        assert_eq!(
            send(&updates, &txt, "192.168.1.9", true).await,
            "NoError signed [SOA example.com.]"
        );
    }
    assert_eq!(
        send(&updates, &txt, "192.168.1.9", true).await,
        "Refused signed []"
    );
}

#[tokio::test]
async fn a_keys_addresses_are_a_push_sources_and_a_dhcp_servers_names_the_hosts() {
    // A name's addresses, to a push source.
    let folder = std::env::temp_dir().join(format!("ipv6ddns-updates-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let (tx, status) = watch::channel(sources::Status::default());
    let push = sources::Push::new(
        "vps",
        &serde_json::from_value(serde_json::json!({})).unwrap(),
        &folder,
        tx,
        Arc::new(Notify::new()),
    )
    .unwrap();
    // A zone's names, to the hosts discovery found.
    let stop = tokio_util::sync::CancellationToken::new();
    let (reports, mut hosts, _requests, _task) =
        discovery::start(discovery::Config::default(), stop.clone());
    let mac = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let origin = discovery::Origin::Protocol {
        protocol: discovery::Protocol::Ndp,
        way: discovery::Way::Answered,
        on: discovery::Interface::new("eth0"),
    };
    reports
        .tell(discovery::Event::Seen(discovery::Sighting::now(
            mac,
            "fd00::55".parse().unwrap(),
            origin,
        )))
        .await;
    let grants = vec![
        Grant::Addresses {
            origin: name("example.com."),
            name: name("vps.example.com."),
            push: Arc::clone(&push),
        },
        Grant::Names {
            origin: name("lan.example.com."),
            reports: reports.clone(),
            reporter: discovery::Reporter::plugin("kea", "update"),
            file: Some(folder.join("names.json")),
        },
    ];
    let updates = Updates {
        keys: vec![KeyAtWork::new("vps", SECRET.to_vec(), None, grants).unwrap()],
        allow: None,
    };
    let update = |zone: &str, changes: Vec<Record>| {
        signed(
            OpCode::Update,
            zone,
            RecordType::SOA,
            changes,
            "vps.",
            SECRET,
        )
    };
    let told = |status: &watch::Receiver<sources::Status>| {
        status
            .borrow()
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };

    let first = update(
        "example.com.",
        vec![
            delete("vps.example.com.", RecordType::A),
            add(
                "vps.example.com.",
                RData::A(A("198.51.100.42".parse().unwrap())),
            ),
            add(
                "vps.example.com.",
                RData::AAAA(AAAA("2001:db8:2::42".parse().unwrap())),
            ),
        ],
    );
    assert_eq!(
        send(&updates, &first, "198.51.100.42", true).await,
        "NoError signed []"
    );
    assert_eq!(told(&status), ["198.51.100.42", "2001:db8:2::42"]);
    // Another IPv4 address: the IPv6 one stays, since the update doesn't mention it.
    let second = update(
        "example.com.",
        vec![
            delete("vps.example.com.", RecordType::A),
            add(
                "vps.example.com.",
                RData::A(A("198.51.100.43".parse().unwrap())),
            ),
        ],
    );
    assert_eq!(
        send(&updates, &second, "198.51.100.42", true).await,
        "NoError signed []"
    );
    assert_eq!(told(&status), ["198.51.100.43", "2001:db8:2::42"]);
    let other = update(
        "example.com.",
        vec![add(
            "www.example.com.",
            RData::A(A("198.51.100.43".parse().unwrap())),
        )],
    );
    assert_eq!(
        send(&updates, &other, "198.51.100.42", true).await,
        "Refused signed []",
        "another name than the source's"
    );

    let lease = update(
        "lan.example.com.",
        vec![
            add(
                "Laptop.lan.example.com.",
                RData::AAAA(AAAA("fd00::55".parse().unwrap())),
            ),
            add(
                "laptop.lan.example.com.",
                RData::Unknown {
                    code: DHCID,
                    rdata: hickory_proto::rr::rdata::NULL::with(vec![0, 1, 2, 3]),
                },
            ),
        ],
    );
    assert_eq!(
        send(&updates, &lease, "192.168.1.1", true).await,
        "NoError signed []"
    );
    let mut names_of_host = async |named: bool| {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = hosts.now();
                if let Some(host) = snapshot
                    .hosts
                    .get(&mac)
                    .filter(|host| host.names.is_empty() != named)
                {
                    return host
                        .names
                        .values()
                        .map(|name| format!("{} by {}", name.name.as_str(), name.said[0].origin))
                        .collect::<Vec<_>>();
                }
                hosts.next().await;
            }
        })
        .await
        .unwrap()
    };
    let named = names_of_host(true).await;
    assert_eq!(named.len(), 1);
    assert!(named[0].starts_with("laptop by "), "{named:?}");

    // The names are kept across a restart, with their DHCID, which the server's next update
    // checks for.
    let kept = load_names(&folder.join("names.json"), &name("lan.example.com.")).unwrap();
    let kept: Vec<(String, RecordType)> = kept
        .records
        .values()
        .flatten()
        .map(|record| (record.name.to_string(), record.record_type()))
        .collect();
    assert_eq!(
        kept,
        [
            ("laptop.lan.example.com.".to_string(), RecordType::AAAA),
            ("laptop.lan.example.com.".to_string(), DHCID)
        ]
    );

    // A name with more than one label, or a wildcard, can't be a host's.
    for refused in [
        "laptop.office.lan.example.com.",
        "*.lan.example.com.",
        "lan.example.com.",
    ] {
        let other = update(
            "lan.example.com.",
            vec![add(refused, RData::AAAA(AAAA("fd00::56".parse().unwrap())))],
        );
        assert_eq!(
            send(&updates, &other, "192.168.1.1", true).await,
            "Refused signed []",
            "{refused}"
        );
    }

    // The lease is released: the name goes at once, not when the discovery lifetime ends.
    let released = update(
        "lan.example.com.",
        vec![delete("laptop.lan.example.com.", RecordType::ANY)],
    );
    assert_eq!(
        send(&updates, &released, "192.168.1.1", true).await,
        "NoError signed []"
    );
    assert!(names_of_host(false).await.is_empty());
    assert!(
        load_names(&folder.join("names.json"), &name("lan.example.com."))
            .unwrap()
            .records
            .is_empty()
    );
    stop.cancel();
    let _ = std::fs::remove_dir_all(&folder);
}

/// A zone update with those prerequisites, signed with a key as a client signs it.
fn update_with(zone: &str, prerequisites: Vec<Record>, changes: Vec<Record>, key: &str) -> Vec<u8> {
    use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
    let mut message = Message::new(77, MessageType::Query, OpCode::Update);
    message.add_query(Query::query(name(zone), RecordType::SOA));
    message.answers = prerequisites;
    message.authorities = changes;
    let signer = TSigner::new(SECRET.to_vec(), TsigAlgorithm::HmacSha256, name(key), 300).unwrap();
    let (record, _) = signer.sign_message(&message, seconds_now()).unwrap();
    message.set_signature(record);
    message.to_vec().unwrap()
}

/// An empty folder for the test.
fn folder_of(of: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("ipv6ddns-{of}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

fn push_in(folder: &Path) -> (Arc<sources::Push>, watch::Receiver<sources::Status>) {
    let (tx, status) = watch::channel(sources::Status::default());
    let push = sources::Push::new(
        "vps",
        &serde_json::from_value(json!({})).unwrap(),
        folder,
        tx,
        Arc::new(Notify::new()),
    )
    .unwrap();
    (push, status)
}

fn addresses_of(push: &Arc<sources::Push>) -> Updates {
    let grant = Grant::Addresses {
        origin: name("example.com."),
        name: name("vps.example.com."),
        push: Arc::clone(push),
    };
    Updates {
        keys: vec![KeyAtWork::new("vps", SECRET.to_vec(), None, vec![grant]).unwrap()],
        allow: None,
    }
}

fn told(status: &watch::Receiver<sources::Status>) -> Vec<String> {
    status
        .borrow()
        .addresses
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[tokio::test]
async fn an_update_of_addresses_changes_what_the_source_has_and_leaves_the_rest() {
    let folder = folder_of("addresses");
    let (push, status) = push_in(&folder);
    let vps = "vps.example.com.";
    let v4 = |ip: &str| RData::A(A(ip.parse().unwrap()));
    let v6 = |ip: &str| RData::AAAA(AAAA(ip.parse().unwrap()));
    let update =
        |prerequisites, changes| update_with("example.com.", prerequisites, changes, "vps.");
    let client = "192.168.1.1";

    // The router's IPv4 address, as /nic/update receives it.
    push.update(&["198.51.100.42".parse().unwrap()], None);
    let updates = addresses_of(&push);
    // A signed query sees it, and so does a prerequisite.
    let a = signed(OpCode::Query, vps, RecordType::A, vec![], "vps.", SECRET);
    assert_eq!(
        send(&updates, &a, client, true).await,
        format!("NoError signed [A {vps}]")
    );
    let mut not_in_use = Record::from_rdata(name(vps), 0, RData::Update0(RecordType::ANY));
    not_in_use.dns_class = DNSClass::NONE;
    assert_eq!(
        send(
            &updates,
            &update(vec![not_in_use], vec![add(vps, v6("2001:db8:2::42"))]),
            client,
            true
        )
        .await,
        "YXDomain signed []"
    );
    assert_eq!(told(&status), ["198.51.100.42"], "nothing changed");

    // Updating only the IPv6 address leaves the IPv4 one.
    let aaaa = |ip: &str| {
        update(
            vec![],
            vec![delete(vps, RecordType::AAAA), add(vps, v6(ip))],
        )
    };
    assert_eq!(
        send(&updates, &aaaa("2001:db8:2::42"), client, true).await,
        "NoError signed []"
    );
    assert_eq!(told(&status), ["198.51.100.42", "2001:db8:2::42"]);

    // After a restart too: the source's file has it.
    drop((updates, push, status));
    let (push, status) = push_in(&folder);
    let updates = addresses_of(&push);
    assert_eq!(
        send(&updates, &aaaa("2001:db8:2::43"), client, true).await,
        "NoError signed []"
    );
    assert_eq!(told(&status), ["198.51.100.42", "2001:db8:2::43"]);

    // Deleting the A records, with the IPv4 address there as a prerequisite, removes only that
    // one.
    let there = Record::from_rdata(name(vps), 0, v4("198.51.100.42"));
    assert_eq!(
        send(
            &updates,
            &update(vec![there], vec![delete(vps, RecordType::A)]),
            client,
            true
        )
        .await,
        "NoError signed []"
    );
    assert_eq!(told(&status), ["2001:db8:2::43"]);
    let _ = std::fs::remove_dir_all(&folder);
}

fn names_of(reports: &discovery::Reports, file: &Path) -> Result<KeyAtWork, String> {
    KeyAtWork::new(
        "kea",
        SECRET.to_vec(),
        None,
        vec![Grant::Names {
            origin: name("lan.example.com."),
            reports: reports.clone(),
            reporter: discovery::Reporter::plugin("kea", "update"),
            file: Some(file.to_path_buf()),
        }],
    )
}

/// A running key, with its expiry tasks until `stop`.
fn at_work(key: KeyAtWork, stop: &CancellationToken) -> Updates {
    for task in key.expiries(stop) {
        tokio::spawn(task);
    }
    Updates {
        keys: vec![key],
        allow: None,
    }
}

/// A host name lease sent with that TTL, as Kea sends it at the lease and at each renewal.
fn lease(host: &str, ip: &str, ttl: u32) -> Vec<u8> {
    let owner = format!("{host}.lan.example.com.");
    let mut record = add(&owner, RData::AAAA(AAAA(ip.parse().unwrap())));
    record.ttl = ttl;
    update_with(
        "lan.example.com.",
        vec![],
        vec![delete(&owner, RecordType::AAAA), record],
        "kea.",
    )
}

/// Whether the key has the name, as its server would query it.
async fn has(updates: &Updates, host: &str) -> bool {
    let query = signed(
        OpCode::Query,
        &format!("{host}.lan.example.com."),
        RecordType::AAAA,
        vec![],
        "kea.",
        SECRET,
    );
    send(updates, &query, "192.168.1.1", true)
        .await
        .contains("AAAA")
}

/// A host discovery found at that address.
async fn found(reports: &discovery::Reports, last: u8, ip: &str) -> discovery::Mac {
    let mac = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, last]);
    reports
        .tell(discovery::Event::Seen(discovery::Sighting::now(
            mac,
            ip.parse().unwrap(),
            discovery::Origin::Protocol {
                protocol: discovery::Protocol::Ndp,
                way: discovery::Way::Answered,
                on: discovery::Interface::new("eth0"),
            },
        )))
        .await;
    mac
}

/// Waits until the host has a name, or none.
async fn named(hosts: &mut discovery::Hosts, mac: discovery::Mac, is: bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if hosts
                .now()
                .hosts
                .get(&mac)
                .is_some_and(|host| host.names.is_empty() != is)
            {
                return;
            }
            hosts.next().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the host has a name: {}, not {is}", !is));
}

#[tokio::test(start_paused = true)]
async fn a_dhcp_servers_name_lasts_a_lease_after_it_last_sent_it() {
    let folder = folder_of("lease");
    let file = names_file(&folder, "kea", &name("lan.example.com."));
    let stop = CancellationToken::new();
    let (reports, mut hosts, _requests, _task) =
        discovery::start(discovery::Config::default(), stop.clone());
    let updates = at_work(names_of(&reports, &file).unwrap(), &stop);
    let mac = found(&reports, 0x55, "fd00::55").await;
    let client = "192.168.1.1";

    // A five-minute TTL: a fifteen-minute lease, since Kea's TTL is a third of it.
    let start = tokio::time::Instant::now();
    assert_eq!(
        send(&updates, &lease("laptop", "fd00::55", 300), client, true).await,
        "NoError signed []"
    );
    named(&mut hosts, mac, true).await;
    tokio::time::sleep_until(start + Duration::from_secs(600)).await;
    assert!(has(&updates, "laptop").await);
    // Sent again, as Kea does at a renewal with ddns-update-on-renew: fifteen more minutes.
    assert_eq!(
        send(&updates, &lease("laptop", "fd00::55", 300), client, true).await,
        "NoError signed []"
    );
    tokio::time::sleep_until(start + Duration::from_secs(1499)).await;
    assert!(has(&updates, "laptop").await, "renewed");
    tokio::time::sleep_until(start + Duration::from_secs(1501)).await;
    assert!(!has(&updates, "laptop").await, "its lease is over");
    named(&mut hosts, mac, false).await;
    assert!(
        load_names(&file, &name("lan.example.com."))
            .unwrap()
            .records
            .is_empty()
    );

    // A TTL of zero lasts a minute.
    let start = tokio::time::Instant::now();
    assert_eq!(
        send(&updates, &lease("tv", "fd00::66", 0), client, true).await,
        "NoError signed []"
    );
    tokio::time::sleep_until(start + Duration::from_secs(59)).await;
    assert!(has(&updates, "tv").await);
    tokio::time::sleep_until(start + Duration::from_secs(61)).await;
    assert!(!has(&updates, "tv").await);

    // A deletion removes it at once.
    assert_eq!(
        send(&updates, &lease("printer", "fd00::77", 300), client, true).await,
        "NoError signed []"
    );
    assert!(has(&updates, "printer").await);
    let deleted = update_with(
        "lan.example.com.",
        vec![],
        vec![delete("printer.lan.example.com.", RecordType::ANY)],
        "kea.",
    );
    assert_eq!(
        send(&updates, &deleted, client, true).await,
        "NoError signed []"
    );
    assert!(!has(&updates, "printer").await);
    stop.cancel();
    let _ = std::fs::remove_dir_all(&folder);
}

#[tokio::test(start_paused = true)]
async fn a_restart_keeps_what_is_left_of_a_names_lease() {
    let folder = folder_of("lease-restart");
    let origin = name("lan.example.com.");
    let file = names_file(&folder, "kea/dhcp", &origin);
    assert_eq!(
        file.file_name().unwrap().to_string_lossy(),
        "names-kea_dhcp,lan.example.com.json"
    );
    let before = CancellationToken::new();
    let (reports, _, _, _) = discovery::start(discovery::Config::default(), before.clone());
    let updates = at_work(names_of(&reports, &file).unwrap(), &before);
    for (host, ip) in [("laptop", "fd00::55"), ("old", "fd00::56")] {
        assert_eq!(
            send(&updates, &lease(host, ip, 300), "192.168.1.1", true).await,
            "NoError signed []"
        );
    }
    drop(updates);
    before.cancel();
    // One sent ten minutes before the restart, and the other twenty, past its lease.
    let mut kept: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    kept["names"]["laptop.lan.example.com."]["sent"] = json!(seconds_now() - 600);
    kept["names"]["old.lan.example.com."]["sent"] = json!(seconds_now() - 1200);
    std::fs::write(&file, kept.to_string()).unwrap();

    let stop = CancellationToken::new();
    let (reports, mut hosts, _requests, _task) =
        discovery::start(discovery::Config::default(), stop.clone());
    let start = tokio::time::Instant::now();
    let updates = at_work(names_of(&reports, &file).unwrap(), &stop);
    assert!(
        !has(&updates, "old").await,
        "its lease ended before the start"
    );
    assert!(has(&updates, "laptop").await);
    // Given to discovery at start: a host found later gets it.
    let mac = found(&reports, 0x55, "fd00::55").await;
    named(&mut hosts, mac, true).await;
    tokio::time::sleep_until(start + Duration::from_secs(290)).await;
    assert!(has(&updates, "laptop").await);
    tokio::time::sleep_until(start + Duration::from_secs(301)).await;
    assert!(!has(&updates, "laptop").await, "five minutes were left");
    named(&mut hosts, mac, false).await;

    // A file ipv6ddns didn't write stops the start, and the error names it.
    std::fs::write(
        &file,
        r#"{"names":{"a.b.lan.example.com.":{"records":[],"sent":0,"ttl":0}}}"#,
    )
    .unwrap();
    let Err(error) = names_of(&reports, &file) else {
        panic!("a file of a name of two labels was read");
    };
    assert!(error.contains("a.b.lan.example.com."), "{error}");
    stop.cancel();
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn a_names_file_of_a_record_of_another_name_stops_the_start() {
    let folder = folder_of("names-other");
    let origin = name("lan.example.com.");
    let file = names_file(&folder, "kea", &origin);
    let other = add(
        "printer.lan.example.com.",
        RData::AAAA(AAAA("fd00::9".parse().unwrap())),
    );
    let bytes = base64::engine::general_purpose::STANDARD.encode(other.to_bytes().unwrap());
    let kept = json!({"names": {"laptop.lan.example.com.": {
        "records": [bytes],
        "sent": seconds_now(),
        "ttl": 300,
    }}});
    std::fs::write(&file, kept.to_string()).unwrap();
    let Err(error) = load_names(&file, &origin) else {
        panic!("a record of printer was read as laptop's");
    };
    assert!(
        error.contains("isn't what ipv6ddns writes there. Remove the file"),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn a_lease_is_three_ttls_a_minute_at_the_least() {
    assert_eq!(lease_of(300), Duration::from_secs(900));
    assert_eq!(lease_of(0), SHORTEST_LEASE);
    assert_eq!(lease_of(10), SHORTEST_LEASE);
    assert_eq!(lease_of(u32::MAX), SHORTEST_LEASE, "as RFC 2181's zero");
    assert_eq!(
        lease_of(i32::MAX.unsigned_abs()),
        Duration::from_secs(3 * u64::from(i32::MAX.unsigned_abs()))
    );
}

/// A key for challenges and addresses, and another key for addresses only.
fn of_two_permissions(provider: &Arc<Kept>, of: &str) -> (Updates, PathBuf) {
    let folder = folder_of(of);
    let (push, _) = push_in(&folder);
    let mut updates = challenges(provider, of);
    let challenges = updates.keys.remove(0).grants.remove(0).0;
    let addresses = |name_of: &str| Grant::Addresses {
        origin: name("example.com."),
        name: name(name_of),
        push: Arc::clone(&push),
    };
    updates.keys = vec![
        KeyAtWork::new(
            "nas",
            SECRET.to_vec(),
            None,
            vec![challenges, addresses("nas.lan.example.com.")],
        )
        .unwrap(),
        KeyAtWork::new(
            "other",
            SECRET.to_vec(),
            None,
            vec![addresses("other.example.com.")],
        )
        .unwrap(),
    ];
    (updates, folder)
}

#[tokio::test]
async fn an_update_goes_to_the_permission_that_holds_all_of_it_and_is_counted() {
    let provider = Arc::new(Kept::default());
    let (updates, folder) = of_two_permissions(&provider, "two-permissions");
    let lan = "192.168.1.9";
    let challenge = "_acme-challenge.nas.lan.example.com.";
    let address = add(
        "nas.lan.example.com.",
        RData::A(A("192.0.2.7".parse().unwrap())),
    );
    let update = |changes| update_with("example.com.", vec![], changes, "nas.");

    assert_eq!(
        send(&updates, &update(vec![address.clone()]), lan, true).await,
        "NoError signed []",
        "an address, of the permission of addresses"
    );
    assert_eq!(
        send(
            &updates,
            &update(vec![add(challenge, text("t"))]),
            lan,
            true
        )
        .await,
        "NoError signed []",
        "a challenge, of the permission of challenges"
    );
    assert_eq!(
        send(
            &updates,
            &update(vec![add(challenge, text("u")), address.clone()]),
            lan,
            true
        )
        .await,
        "Refused signed []",
        "both in one: of no one permission"
    );
    assert_eq!(
        send(
            &updates,
            &update(vec![
                add(challenge, text("in")),
                add(
                    "www.example.com.",
                    RData::A(A("192.0.2.1".parse().unwrap()))
                ),
            ]),
            lan,
            true
        )
        .await,
        "Refused signed []",
        "one of two out of its permissions: none applied"
    );
    assert_eq!(provider.of("_acme-challenge.nas.lan.example.com"), ["t"]);

    // The status counts both, under the key that sent them.
    let status = updates.status();
    assert_eq!(status["nas"]["applied"], 2);
    assert_eq!(status["nas"]["refused"], 2);
    assert!(status["nas"]["last_update_seconds_ago"].is_u64());
    assert_eq!(status["other"]["applied"], 0);
    assert!(status["other"]["last_update_seconds_ago"].is_null());

    // Past the per-minute challenge limit, challenges are refused but addresses aren't.
    for _ in 1..A_MINUTE {
        assert_eq!(
            send(
                &updates,
                &update(vec![add(challenge, text("t"))]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
    }
    assert_eq!(
        send(
            &updates,
            &update(vec![add(challenge, text("t"))]),
            lan,
            true
        )
        .await,
        "Refused signed []",
        "past the limit"
    );
    assert_eq!(
        send(&updates, &update(vec![address.clone()]), lan, true).await,
        "NoError signed []",
        "the permission of addresses has no limit"
    );
    // As the minute passes, it is allowed again.
    if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(61)) {
        for at in updates.keys[0].recent.lock().unwrap().iter_mut() {
            *at = earlier;
        }
        assert_eq!(
            send(
                &updates,
                &update(vec![add(challenge, text("t"))]),
                lan,
                true
            )
            .await,
            "NoError signed []",
            "a minute later"
        );
    }
    let _ = std::fs::remove_dir_all(&folder);
    let _ = std::fs::remove_dir_all(kept_in("two-permissions").parent().unwrap());
}

#[tokio::test]
async fn a_signed_query_is_answered_from_its_own_keys_permission_alone() {
    let provider = Arc::new(Kept::default());
    let (updates, folder) = of_two_permissions(&provider, "signed-queries");
    let lan = "192.168.1.9";
    let challenge = "_acme-challenge.nas.lan.example.com.";
    let update = update_with(
        "example.com.",
        vec![],
        vec![add(challenge, text("token"))],
        "nas.",
    );
    assert_eq!(
        send(&updates, &update, lan, true).await,
        "NoError signed []"
    );
    let query = |about: &str, kind: RecordType, key: &str| {
        signed(OpCode::Query, about, kind, vec![], key, SECRET)
    };
    // The zone's SOA at its apex is an authoritative answer.
    let bytes = query("example.com.", RecordType::SOA, "nas.");
    let message = Message::from_vec(&bytes).unwrap();
    let Handled::Reply(reply) = updates
        .handle(&bytes, &message, lan.parse().unwrap(), true, true, None)
        .await
    else {
        panic!("not answered")
    };
    let reply = Message::from_vec(&reply).unwrap();
    assert!(reply.metadata.authoritative);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(reply.answers[0].record_type(), RecordType::SOA);
    assert!(reply.authorities.is_empty());
    // The TXT its permission covers, to its key only.
    assert_eq!(
        send(
            &updates,
            &query(challenge, RecordType::TXT, "nas."),
            lan,
            true
        )
        .await,
        format!("NoError signed [TXT {challenge}]")
    );
    assert_eq!(
        send(
            &updates,
            &query(challenge, RecordType::TXT, "other."),
            lan,
            true
        )
        .await,
        "as any other, signed",
        "signed by another key"
    );
    let mut unsigned = Message::new(1, MessageType::Query, OpCode::Query);
    unsigned.add_query(Query::query(name(challenge), RecordType::TXT));
    assert_eq!(
        send(&updates, &unsigned.to_vec().unwrap(), lan, true).await,
        "as any other",
        "unsigned"
    );
    let _ = std::fs::remove_dir_all(&folder);
    let _ = std::fs::remove_dir_all(kept_in("signed-queries").parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_concurrent_updates_of_one_challenge_lose_none() {
    let provider = Arc::new(Kept::default());
    let updates = Arc::new(challenges(&provider, "concurrent"));
    let challenge = "_acme-challenge.nas.lan.example.com.";
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let updates = Arc::clone(&updates);
            let bytes = update_of(vec![add(challenge, text(&format!("value-{i:02}")))]);
            tokio::spawn(async move { send(&updates, &bytes, "192.168.1.9", true).await })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.unwrap(), "NoError signed []");
    }
    let want: Vec<String> = (0..20).map(|i| format!("value-{i:02}")).collect();
    assert_eq!(provider.of("_acme-challenge.nas.lan.example.com"), want);
    let _ = std::fs::remove_dir_all(kept_in("concurrent").parent().unwrap());
}

#[tokio::test]
async fn any_update_applied_stays_within_its_permissions_names_and_types() {
    let provider = Arc::new(Kept::default());
    let updates = challenges(&provider, "fuzzed");
    // Updates as a fuzzer makes them, the same every run: a xorshift with a fixed seed.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut below = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let names = [
        "_acme-challenge.nas.lan.example.com.",
        "_acme-challenge.lan.example.com.",
        "_acme-challenge.www.example.com.",
        "_acme-challenge.nas.lan.example.org.",
        "nas.lan.example.com.",
        "example.com.",
    ];
    let zones = ["example.com.", "lan.example.com.", "com."];
    let mut applied = 0;
    for _ in 0..2000 {
        let changes: Vec<Record> = (0..1 + below(3))
            .map(|_| {
                let owner = names[below(names.len())];
                let data = match below(3) {
                    0 => text(&format!("v{}", below(4))),
                    1 => RData::A(A("192.0.2.1".parse().unwrap())),
                    _ => RData::Update0(RecordType::TXT),
                };
                let mut record = add(owner, data);
                record.dns_class = [DNSClass::IN, DNSClass::NONE, DNSClass::ANY][below(3)];
                record
            })
            .collect();
        let bytes = signed(
            OpCode::Update,
            zones[below(zones.len())],
            RecordType::SOA,
            changes,
            "nas.",
            SECRET,
        );
        updates.keys[0].recent.lock().unwrap().clear();
        if send(&updates, &bytes, "192.168.1.9", true)
            .await
            .starts_with("NoError")
        {
            applied += 1;
        }
    }
    assert!(applied > 20, "only {applied} applied");
    for written in provider.texts.lock().unwrap().keys() {
        assert!(
            written.starts_with("_acme-challenge.") && written.ends_with(".lan.example.com"),
            "{written}"
        );
    }
    let _ = std::fs::remove_dir_all(kept_in("fuzzed").parent().unwrap());
}
