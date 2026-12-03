//! A length of time, as a configuration writes it.

use std::fmt;
use std::time::Duration;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};

/// A length of time read from a configuration: `90s`, `5m`, `1h30m`, `2d`, or a number of
/// seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span(pub Duration);

impl From<Span> for Duration {
    fn from(span: Span) -> Self {
        span.0
    }
}

const WRITE: &str = "write a time as 90s, 5m, 1h30m or 2d, or as a number of seconds";

/// Reads a length of time: numbers each with a unit, `ms`, `s`, `m`, `h` or `d`, one after the
/// other; or a number alone, of seconds.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("the time is empty: {WRITE}"));
    }
    if let Ok(seconds) = text.parse::<u64>() {
        return of_seconds(seconds).ok_or_else(|| format!("{text:?} is too long a time: {WRITE}"));
    }
    let mut total = Duration::ZERO;
    let mut rest = text;
    while !rest.is_empty() {
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        if digits == 0 {
            return Err(format!("{text:?} is not a time: {WRITE}"));
        }
        let number: u64 = rest[..digits]
            .parse()
            .map_err(|_| format!("{text:?} is too long a time: {WRITE}"))?;
        rest = &rest[digits..];
        let letters = rest.len()
            - rest
                .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                .len();
        let seconds = |each: u64| {
            number
                .checked_mul(each)
                .map(Duration::from_secs)
                .ok_or_else(|| format!("{text:?} is too long a time: {WRITE}"))
        };
        let part = match &rest[..letters] {
            "ms" => Duration::from_millis(number),
            "s" => seconds(1)?,
            "m" => seconds(60)?,
            "h" => seconds(3600)?,
            "d" => seconds(86400)?,
            "" => return Err(format!("{text:?} has a number without a unit: {WRITE}")),
            unit => {
                return Err(format!(
                    "{text:?} has the unit {unit:?}, which is none of ms, s, m, h and d: {WRITE}"
                ));
            }
        };
        total = total
            .checked_add(part)
            .ok_or_else(|| format!("{text:?} is too long a time: {WRITE}"))?;
        rest = &rest[letters..];
    }
    if total > LONGEST {
        return Err(format!("{text:?} is too long a time: {WRITE}"));
    }
    Ok(total)
}

/// The longest time taken, ten years: more than any setting needs, and far from what a clock
/// adds without overflow.
const LONGEST: Duration = Duration::from_secs(10 * 365 * 86400);

fn of_seconds(seconds: u64) -> Option<Duration> {
    Some(Duration::from_secs(seconds)).filter(|time| *time <= LONGEST)
}

impl<'de> Deserialize<'de> for Span {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SpanVisitor;

        impl Visitor<'_> for SpanVisitor {
            type Value = Span;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a time, as 90s, 5m, 1h30m or 2d, or a number of seconds")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Span, E> {
                parse_duration(text).map(Span).map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, seconds: u64) -> Result<Span, E> {
                of_seconds(seconds)
                    .map(Span)
                    .ok_or_else(|| E::custom(format!("{seconds} is too long a time: {WRITE}")))
            }

            fn visit_i64<E: de::Error>(self, seconds: i64) -> Result<Span, E> {
                let seconds = u64::try_from(seconds)
                    .map_err(|_| E::custom(format!("{seconds} is less than no time: {WRITE}")))?;
                self.visit_u64(seconds)
            }

            fn visit_f64<E: de::Error>(self, seconds: f64) -> Result<Span, E> {
                if seconds.is_finite() && seconds >= 0.0 && seconds.fract() == 0.0 && seconds < 1e15
                {
                    self.visit_u64(seconds as u64)
                } else {
                    Err(E::custom(format!(
                        "{seconds} is not a whole number of seconds: {WRITE}"
                    )))
                }
            }
        }

        deserializer.deserialize_any(SpanVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_what_a_configuration_writes() {
        for (text, seconds) in [
            ("90s", 90),
            ("5m", 300),
            ("1h30m", 5400),
            ("2d", 172_800),
            ("45", 45),
            (" 10s ", 10),
            ("0", 0),
            ("1h0m5s", 3605),
        ] {
            assert_eq!(
                parse_duration(text),
                Ok(Duration::from_secs(seconds)),
                "{text}"
            );
        }
        assert_eq!(parse_duration("250ms"), Ok(Duration::from_millis(250)));
    }

    #[test]
    fn it_says_what_to_write_instead() {
        for text in [
            "",
            "m",
            "5x",
            "5 m",
            "1.5h",
            "-5s",
            "5m3",
            "99999999999999999999s",
            "18446744073709551615d",
            "18446744073709551615s",
            "9300000000000000000",
            "3651d",
        ] {
            let error = parse_duration(text).unwrap_err();
            assert!(error.contains("90s, 5m, 1h30m or 2d"), "{text:?}: {error}");
        }
        assert!(parse_duration("5min").unwrap_err().contains("\"min\""));
        // Ten years at the most: a clock can't have a time of 2^63 seconds added to it.
        assert_eq!(parse_duration("3650d").unwrap(), LONGEST);
        assert!(serde_json::from_str::<Span>("18446744073709551615").is_err());
        assert!(serde_json::from_str::<Span>("1e14").is_err());
    }

    #[test]
    fn it_is_read_from_a_text_or_a_number() {
        assert_eq!(
            serde_json::from_str::<Span>("\"10m\"").unwrap().0,
            Duration::from_secs(600)
        );
        assert_eq!(
            serde_json::from_str::<Span>("30").unwrap().0,
            Duration::from_secs(30)
        );
        assert_eq!(
            serde_json::from_str::<Span>("30.0").unwrap().0,
            Duration::from_secs(30)
        );
        assert!(serde_json::from_str::<Span>("-1").is_err());
        assert!(serde_json::from_str::<Span>("1.5").is_err());
        // Too large for a time, or below zero: refused, not wrapped.
        for number in ["1e300", "1e15", "-1e12", "18446744073709551616"] {
            assert!(serde_json::from_str::<Span>(number).is_err(), "{number}");
        }
        assert!(
            serde_json::from_str::<Span>("true")
                .unwrap_err()
                .to_string()
                .contains("a time, as 90s")
        );
    }
}
