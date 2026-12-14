//! Native API framing: plain, or encrypted with Noise, including the Noise handshake.

use std::io;

use snow::TransportState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// ESPHome's Noise pattern, and the prologue both sides use.
const PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"NoiseAPIInit\x00\x00";
/// The first byte of a plain frame, and of a Noise frame.
const PLAIN: u8 = 0x00;
const NOISE: u8 = 0x01;
/// The longest message accepted; Home Assistant's are far shorter.
const LONGEST: usize = 65535;

/// Why a connection is refused.
#[derive(Debug)]
pub enum Refused {
    /// It closed, or sent something that isn't a frame.
    Broken(io::Error),
    /// It is unencrypted, but the device has a key.
    NeedsEncryption,
    /// It uses Noise with a different key, or the device has none.
    WrongKey,
}

impl From<io::Error> for Refused {
    fn from(error: io::Error) -> Self {
        Self::Broken(error)
    }
}

fn broken(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// How an accepted connection communicates.
pub enum Mode {
    Plain,
    Noise(Box<TransportState>),
}

async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = reader.read_u8().await?;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(broken("a varint in a frame is too long"))
}

fn varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// The rest of a Noise frame after its first byte: its length, then that many bytes.
async fn noise_rest<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let length = usize::from(reader.read_u16().await?);
    let mut data = vec![0u8; length];
    reader.read_exact(&mut data).await?;
    Ok(data)
}

async fn noise_frame<W: AsyncWrite + Unpin>(writer: &mut W, data: &[u8]) -> io::Result<()> {
    let length = u16::try_from(data.len()).map_err(|_| broken("a frame is too long"))?;
    let mut frame = vec![NOISE];
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(data);
    writer.write_all(&frame).await
}

/// Accepts a connection: detects plain or Noise, and performs the Noise handshake.
///
/// - With a key, only a Noise connection using that key is accepted.
/// - Without one, as before Home Assistant provides it, a plain connection is accepted, and a
///   Noise one with an all-zero key when the device may be given its key.
///
/// It returns how the connection communicates, and whether the client has the device's key.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    name: &str,
    mac: &str,
    key: Option<&[u8; 32]>,
    provisioning: bool,
) -> Result<(Mode, bool), Refused> {
    let first = stream.read_u8().await?;
    let reject = |why: &str| {
        let mut data = vec![0x01];
        data.extend_from_slice(why.as_bytes());
        data
    };
    match (first, key) {
        (PLAIN, None) => Ok((Mode::Plain, false)),
        (PLAIN, Some(_)) => {
            // Answer as a device with a key does, so the client learns it needs one.
            let _ = noise_frame(stream, &reject("Bad indicator byte")).await;
            Err(Refused::NeedsEncryption)
        }
        (NOISE, key) => {
            // The client's empty hello, then the first handshake message.
            let _hello = noise_rest(stream).await?;
            if stream.read_u8().await? != NOISE {
                return Err(Refused::Broken(broken(
                    "the handshake is not a Noise frame",
                )));
            }
            let message = noise_rest(stream).await?;
            let mut hello = vec![0x01];
            hello.extend_from_slice(name.as_bytes());
            hello.push(0);
            hello.extend_from_slice(mac.as_bytes());
            hello.push(0);
            noise_frame(stream, &hello).await?;
            // A device waiting for its key uses an all-zero key, so the key it receives isn't sent
            // in the clear. Such a client has no real key, and isn't trusted.
            let zeros = [0u8; 32];
            let (spoken, trusted) = match key {
                Some(key) => (Some(key), true),
                None if provisioning => (Some(&zeros), false),
                None => (None, false),
            };
            let taken = spoken.and_then(|key| {
                let mut noise = snow::Builder::new(PATTERN.parse().ok()?)
                    .psk(0, key)
                    .ok()?
                    .prologue(PROLOGUE)
                    .ok()?
                    .build_responder()
                    .ok()?;
                // A payload that doesn't fit is an error from snow, not a panic; the reply is the
                // ephemeral key and a tag, 48 bytes.
                let mut payload = [0u8; 128];
                noise.read_message(message.get(1..)?, &mut payload).ok()?;
                let mut reply = [0u8; 128];
                let length = noise.write_message(&[], &mut reply).ok()?;
                Some((noise, reply[..length].to_vec()))
            });
            let Some((noise, reply)) = taken else {
                let _ = noise_frame(stream, &reject("Handshake MAC failure")).await;
                return Err(Refused::WrongKey);
            };
            let mut data = vec![0x00];
            data.extend_from_slice(&reply);
            noise_frame(stream, &data).await?;
            let transport = noise
                .into_transport_mode()
                .map_err(|error| Refused::Broken(broken(&error.to_string())))?;
            Ok((Mode::Noise(Box::new(transport)), trusted))
        }
        _ => Err(Refused::Broken(broken(
            "the first byte is not a known frame type",
        ))),
    }
}

/// A frame as read, before its content is decoded.
pub enum Raw {
    /// A plain frame: its message type and the message.
    Plain(u32, Vec<u8>),
    /// A Noise frame, still encrypted.
    Sealed(Vec<u8>),
}

/// Reads the next frame. `started` is whether a plain frame's first byte was already read,
/// as for the first frame, whose first byte revealed the connection type.
pub async fn read<R: AsyncRead + Unpin>(
    reader: &mut R,
    plain: bool,
    started: bool,
) -> io::Result<Raw> {
    if !plain {
        if reader.read_u8().await? != NOISE {
            return Err(broken("a frame is not a Noise frame"));
        }
        return Ok(Raw::Sealed(noise_rest(reader).await?));
    }
    if !started && reader.read_u8().await? != PLAIN {
        return Err(broken("a frame is not a plaintext frame"));
    }
    let length = usize::try_from(read_varint(reader).await?)
        .ok()
        .filter(|length| *length <= LONGEST)
        .ok_or_else(|| broken("a message is too long"))?;
    let kind = u32::try_from(read_varint(reader).await?)
        .map_err(|_| broken("a message's type is out of range"))?;
    let mut data = vec![0u8; length];
    reader.read_exact(&mut data).await?;
    Ok(Raw::Plain(kind, data))
}

/// A frame's message: its type and its bytes.
pub fn open(raw: Raw, mode: &mut Mode) -> io::Result<(u32, Vec<u8>)> {
    match (raw, mode) {
        (Raw::Plain(kind, data), _) => Ok((kind, data)),
        (Raw::Sealed(sealed), Mode::Noise(noise)) => {
            let mut plain = vec![0u8; sealed.len()];
            let length = noise
                .read_message(&sealed, &mut plain)
                .map_err(|error| broken(&error.to_string()))?;
            let (head, data) = plain[..length]
                .split_first_chunk::<4>()
                .ok_or_else(|| broken("a message is too short"))?;
            let kind = u32::from(u16::from_be_bytes([head[0], head[1]]));
            let said = usize::from(u16::from_be_bytes([head[2], head[3]]));
            Ok((
                kind,
                data.get(..said)
                    .ok_or_else(|| broken("a message is shorter than it says"))?
                    .to_vec(),
            ))
        }
        (Raw::Sealed(_), Mode::Plain) => Err(broken("a Noise frame on a plaintext connection")),
    }
}

/// A message framed, ready to send.
pub fn seal(kind: u32, data: &[u8], mode: &mut Mode) -> io::Result<Vec<u8>> {
    match mode {
        Mode::Plain => {
            let mut frame = vec![PLAIN];
            varint(data.len() as u64, &mut frame);
            varint(u64::from(kind), &mut frame);
            frame.extend_from_slice(data);
            Ok(frame)
        }
        Mode::Noise(noise) => {
            let kind =
                u16::try_from(kind).map_err(|_| broken("a message's type is out of range"))?;
            let length = u16::try_from(data.len()).map_err(|_| broken("a message is too long"))?;
            let mut plain = kind.to_be_bytes().to_vec();
            plain.extend_from_slice(&length.to_be_bytes());
            plain.extend_from_slice(data);
            let mut sealed = vec![0u8; plain.len() + 16];
            let written = noise
                .write_message(&plain, &mut sealed)
                .map_err(|error| broken(&error.to_string()))?;
            let mut frame = vec![NOISE];
            frame.extend_from_slice(
                &u16::try_from(written)
                    .map_err(|_| broken("a frame is too long"))?
                    .to_be_bytes(),
            );
            frame.extend_from_slice(&sealed[..written]);
            Ok(frame)
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// The other side: a client using Noise with a key, as Home Assistant does.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        key: &[u8; 32],
    ) -> Result<(Mode, String, String), String> {
        let mut noise = snow::Builder::new(PATTERN.parse().unwrap())
            .psk(0, key)
            .unwrap()
            .prologue(PROLOGUE)
            .unwrap()
            .build_initiator()
            .unwrap();
        stream.write_all(&[NOISE, 0, 0]).await.unwrap();
        let mut message = [0u8; 128];
        let length = noise.write_message(&[], &mut message).unwrap();
        let mut data = vec![0x00];
        data.extend_from_slice(&message[..length]);
        noise_frame(stream, &data).await.unwrap();
        assert_eq!(
            stream.read_u8().await.map_err(|error| error.to_string())?,
            NOISE
        );
        let hello = noise_rest(stream).await.unwrap();
        let mut parts = hello[1..].split(|byte| *byte == 0);
        let name = String::from_utf8_lossy(parts.next().unwrap()).into_owned();
        let mac = String::from_utf8_lossy(parts.next().unwrap()).into_owned();
        assert_eq!(stream.read_u8().await.unwrap(), NOISE);
        let reply = noise_rest(stream).await.unwrap();
        if reply[0] != 0 {
            return Err(String::from_utf8_lossy(&reply[1..]).into_owned());
        }
        let mut payload = [0u8; 128];
        noise
            .read_message(&reply[1..], &mut payload)
            .map_err(|error| error.to_string())?;
        Ok((
            Mode::Noise(Box::new(noise.into_transport_mode().unwrap())),
            name,
            mac,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::testing::connect;
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[tokio::test]
    async fn a_connection_over_noise_with_the_devices_key_is_taken_and_speaks_both_ways() {
        let (mut client, mut device) = tokio::io::duplex(4096);
        let served = tokio::spawn(async move {
            let mut mode = accept(
                &mut device,
                "ipv6ddns",
                "02:11:22:33:44:55",
                Some(&KEY),
                false,
            )
            .await
            .unwrap()
            .0;
            let raw = read(&mut device, false, false).await.unwrap();
            let (kind, data) = open(raw, &mut mode).unwrap();
            let frame = seal(kind + 1, &data, &mut mode).unwrap();
            device.write_all(&frame).await.unwrap();
        });
        let (mut mode, name, mac) = connect(&mut client, &KEY).await.unwrap();
        assert_eq!(
            (name.as_str(), mac.as_str()),
            ("ipv6ddns", "02:11:22:33:44:55")
        );
        let frame = seal(7, b"hello", &mut mode).unwrap();
        client.write_all(&frame).await.unwrap();
        let raw = read(&mut client, false, false).await.unwrap();
        assert_eq!(open(raw, &mut mode).unwrap(), (8, b"hello".to_vec()));
        served.await.unwrap();
    }

    #[tokio::test]
    async fn another_key_a_plain_connection_and_a_device_without_a_key_are_told_apart() {
        // A different key from the device's.
        let (mut client, mut device) = tokio::io::duplex(4096);
        let served = tokio::spawn(async move {
            accept(
                &mut device,
                "ipv6ddns",
                "02:11:22:33:44:55",
                Some(&KEY),
                false,
            )
            .await
            .err()
        });
        assert_eq!(
            connect(&mut client, &[8; 32]).await.err().unwrap(),
            "Handshake MAC failure"
        );
        assert!(matches!(served.await.unwrap(), Some(Refused::WrongKey)));

        // A plain connection to a device with a key is told it needs one.
        let (mut client, mut device) = tokio::io::duplex(4096);
        let served = tokio::spawn(async move {
            accept(
                &mut device,
                "ipv6ddns",
                "02:11:22:33:44:55",
                Some(&KEY),
                false,
            )
            .await
            .err()
        });
        client.write_all(&[PLAIN, 0, 1]).await.unwrap();
        assert_eq!(
            client.read_u8().await.unwrap(),
            NOISE,
            "what its client reads as: encryption is needed"
        );
        assert!(matches!(
            served.await.unwrap(),
            Some(Refused::NeedsEncryption)
        ));

        // A device without a key yet accepts a plain one, whose first byte was already read.
        let (mut client, mut device) = tokio::io::duplex(4096);
        let mut mode = Mode::Plain;
        client
            .write_all(&seal(300, &[1, 2, 3], &mut mode).unwrap())
            .await
            .unwrap();
        let taken = accept(&mut device, "ipv6ddns", "02:11:22:33:44:55", None, true)
            .await
            .unwrap();
        assert!(matches!(taken, (Mode::Plain, false)));
        let Raw::Plain(kind, data) = read(&mut device, true, true).await.unwrap() else {
            panic!()
        };
        assert_eq!(
            (kind, data),
            (300, vec![1, 2, 3]),
            "a type and a length of more than a byte"
        );
        // A Noise one is refused: there is no key to use.
        let (mut client, mut device) = tokio::io::duplex(4096);
        let served = tokio::spawn(async move {
            accept(&mut device, "ipv6ddns", "02:11:22:33:44:55", None, false)
                .await
                .err()
        });
        assert!(connect(&mut client, &KEY).await.is_err());
        assert!(matches!(served.await.unwrap(), Some(Refused::WrongKey)));
        // One that may be given its key accepts an all-zero key, from a client it doesn't
        // trust.
        let (mut client, mut device) = tokio::io::duplex(4096);
        let served = tokio::spawn(async move {
            accept(&mut device, "ipv6ddns", "02:11:22:33:44:55", None, true)
                .await
                .map(|(_, trusted)| trusted)
                .ok()
        });
        assert!(connect(&mut client, &[0; 32]).await.is_ok());
        assert_eq!(served.await.unwrap(), Some(false));
    }

    /// What `read` makes of these bytes on a plain connection whose first byte wasn't read.
    async fn plain(bytes: &[u8]) -> io::Result<(u32, Vec<u8>)> {
        match read(&mut &bytes[..], true, false).await? {
            Raw::Plain(kind, data) => Ok((kind, data)),
            Raw::Sealed(_) => panic!("sealed"),
        }
    }

    #[tokio::test]
    async fn a_plain_frame_that_is_broken_is_an_error() {
        let written = seal(300, &[1, 2, 3], &mut Mode::Plain).unwrap();
        assert_eq!(plain(&written).await.unwrap(), (300, vec![1, 2, 3]));
        let mut too_long = vec![PLAIN];
        varint(LONGEST as u64 + 1, &mut too_long);
        too_long.push(1);
        let mut varint_too_long = vec![PLAIN];
        varint_too_long.extend([0xff; 11]);
        for (broken, bytes) in [
            ("a length over the longest", too_long),
            ("a number too long", varint_too_long),
            ("a length cut off", vec![PLAIN, 0x80]),
            ("no type", vec![PLAIN, 1]),
            ("data cut off", vec![PLAIN, 4, 1, 1, 2]),
            ("a frame of Noise", vec![NOISE, 0, 0]),
        ] {
            assert!(plain(&bytes).await.is_err(), "{broken}");
        }
        assert_eq!(
            plain(&[]).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    /// Both sides of a Noise connection with the key.
    async fn both() -> (Mode, Mode) {
        let (mut client, mut device) = tokio::io::duplex(4096);
        let served = tokio::spawn(async move {
            accept(
                &mut device,
                "ipv6ddns",
                "02:11:22:33:44:55",
                Some(&KEY),
                false,
            )
            .await
            .unwrap()
            .0
        });
        let (mode, _, _) = connect(&mut client, &KEY).await.unwrap();
        (mode, served.await.unwrap())
    }

    #[tokio::test]
    async fn a_noise_frame_that_is_broken_is_an_error() {
        for cut in [vec![NOISE], vec![NOISE, 0], vec![NOISE, 0, 4, 1, 2]] {
            assert!(read(&mut &cut[..], false, false).await.is_err(), "{cut:?}");
        }

        // A first byte that starts no kind of frame.
        let (mut client, mut device) = tokio::io::duplex(4096);
        client.write_all(&[2, 0, 0]).await.unwrap();
        let refused = accept(
            &mut device,
            "ipv6ddns",
            "02:11:22:33:44:55",
            Some(&KEY),
            false,
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(refused, Refused::Broken(_)));
        // A second handshake frame that isn't a Noise frame.
        let (mut client, mut device) = tokio::io::duplex(4096);
        client.write_all(&[NOISE, 0, 0, PLAIN, 0, 0]).await.unwrap();
        let refused = accept(
            &mut device,
            "ipv6ddns",
            "02:11:22:33:44:55",
            Some(&KEY),
            false,
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(refused, Refused::Broken(_)));

        // A message too long for a Noise frame isn't sealed.
        let (mut client, mut device) = both().await;
        assert!(seal(7, &vec![0; 65536], &mut client).is_err());
        assert!(seal(0x10000, b"hello", &mut client).is_err());
        // Nothing was sealed, so the next sealed message is the next one the device opens.
        let frame = seal(7, b"hello", &mut client).unwrap();
        let raw = read(&mut &frame[..], false, false).await.unwrap();
        assert_eq!(open(raw, &mut device).unwrap(), (7, b"hello".to_vec()));

        // A message shorter than its stated length.
        let Mode::Noise(noise) = &mut client else {
            panic!()
        };
        let mut sealed = [0u8; 64];
        let length = noise
            .write_message(&[0, 7, 0, 10, 1, 2], &mut sealed)
            .unwrap();
        let error = open(Raw::Sealed(sealed[..length].to_vec()), &mut device).unwrap_err();
        assert!(
            error.to_string().contains("shorter than it says"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_noise_frame_said_again_or_out_of_turn_is_an_error() {
        // Each frame opens with the next nonce, so a replayed or reordered frame doesn't
        // open.
        let (mut client, mut device) = both().await;
        seal(7, b"first", &mut client).unwrap();
        let second = seal(7, b"second", &mut client).unwrap();
        let raw = read(&mut &second[..], false, false).await.unwrap();
        assert!(open(raw, &mut device).is_err());

        let (mut client, mut device) = both().await;
        let first = seal(7, b"first", &mut client).unwrap();
        let raw = read(&mut &first[..], false, false).await.unwrap();
        assert_eq!(open(raw, &mut device).unwrap(), (7, b"first".to_vec()));
        let raw = read(&mut &first[..], false, false).await.unwrap();
        assert!(open(raw, &mut device).is_err());
    }
}
