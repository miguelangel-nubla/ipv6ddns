//! Texts in the order a person reads them.

use std::cmp::Ordering;

/// `a` and `b` in the order a person reads them: a run of digits by its value, so `2` before
/// `10`, and the rest by character, without case. Two that differ only in case, or in zeros
/// before a number, are then told apart by their bytes, so that only the same text is equal.
pub fn natural(a: &str, b: &str) -> Ordering {
    let (mut x, mut y) = (a, b);
    loop {
        match (run(x), run(y)) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some((p, p_digits, p_rest)), Some((q, q_digits, q_rest))) => {
                let order = if p_digits && q_digits {
                    let (p, q) = (p.trim_start_matches('0'), q.trim_start_matches('0'));
                    p.len().cmp(&q.len()).then_with(|| p.cmp(q))
                } else {
                    lower(p).cmp(lower(q))
                };
                if order.is_ne() {
                    return order;
                }
                (x, y) = (p_rest, q_rest);
            }
        }
    }
}

/// The first run of `text`, of digits or of other characters, whether it is of digits, and
/// what is after it. None, of an empty text.
fn run(text: &str) -> Option<(&str, bool, &str)> {
    let digits = text.chars().next()?.is_ascii_digit();
    let end = text
        .find(|c: char| c.is_ascii_digit() != digits)
        .unwrap_or(text.len());
    let (run, rest) = text.split_at(end);
    Some((run, digits, rest))
}

fn lower(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars().flat_map(char::to_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sorted(texts: &[&str]) -> Vec<String> {
        let mut texts: Vec<String> = texts.iter().map(ToString::to_string).collect();
        texts.sort_by(|a, b| natural(a, b));
        texts
    }

    #[test]
    fn numbers_by_their_value_and_the_rest_by_character() {
        assert_eq!(
            sorted(&["host10", "Host2", "host1", "host", "host-2", "a"]),
            ["a", "host", "host1", "Host2", "host10", "host-2"]
        );
        assert_eq!(sorted(&["154", "2", "57", "9"]), ["2", "9", "57", "154"]);
    }

    #[test]
    fn only_the_same_text_is_equal() {
        assert_eq!(natural("a", "a"), Ordering::Equal);
        assert_ne!(natural("A", "a"), Ordering::Equal);
        assert_ne!(natural("02", "2"), Ordering::Equal);
    }
}
