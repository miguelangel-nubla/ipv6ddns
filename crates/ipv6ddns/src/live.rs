//! The report in the terminal, with `--live`: the same tree as the page and the text, drawn
//! again as the state changes, in place of the log.

use std::io::Write as _;
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::style::{Color, Stylize};
use crossterm::{cursor, execute, queue, terminal};
use tokio_util::sync::CancellationToken;

use crate::app::State;
use crate::report::{Line, Mood, Paint, Role};

/// How often the report is drawn again.
const AGAIN: Duration = Duration::from_secs(1);

/// A line of the screen: its parts, each with how it is drawn.
pub type Shown = Vec<(Paint, String)>;

/// A text in lines of `room` characters at the most, broken between words where it can be.
fn wrapped(text: &str, room: usize) -> Vec<String> {
    let room = room.max(10);
    let mut out: Vec<String> = Vec::new();
    let mut now = String::new();
    for word in text.split_whitespace() {
        let mut word: Vec<char> = word.chars().collect();
        if !now.is_empty() && now.chars().count() + 1 + word.len() > room {
            out.push(std::mem::take(&mut now));
        }
        if !now.is_empty() {
            now.push(' ');
        }
        // A word longer than a line is broken where the line ends.
        while now.chars().count() + word.len() > room {
            let fits = room - now.chars().count();
            now.extend(word.drain(..fits));
            out.push(std::mem::take(&mut now));
        }
        now.extend(word);
    }
    if !now.is_empty() || out.is_empty() {
        out.push(now);
    }
    out
}

/// The lines of the report, each with how far in it is, in parts. A line that wraps is shown
/// on as many lines as the screen's `width` needs, all in the paint of its first part.
fn lines(sections: &[Line], width: usize) -> Vec<(usize, Shown)> {
    fn walk(line: &Line, depth: usize, width: usize, out: &mut Vec<(usize, Shown)>) {
        let pieces: Shown = line
            .pieces()
            .into_iter()
            .map(|(paint, piece)| (paint, piece.to_string()))
            .collect();
        match pieces.first() {
            Some((paint, _)) if line.wraps => {
                for part in wrapped(line.text.trim_end(), width.saturating_sub(4 * depth)) {
                    out.push((depth, vec![(*paint, part)]));
                }
            }
            _ => out.push((depth, pieces)),
        }
        for under in &line.under {
            walk(under, depth + 1, width, out);
        }
    }
    let mut out = Vec::new();
    for (i, section) in sections.iter().enumerate() {
        if i > 0 {
            out.push((0, Vec::new()));
        }
        walk(section, 0, width, &mut out);
    }
    out
}

/// A line's parts, after its indent, cut at `width` characters.
fn cut(depth: usize, pieces: &[(Paint, String)], width: usize) -> Shown {
    let mut left = width;
    let mut out = Vec::new();
    let indent = "    ".repeat(depth);
    for (paint, text) in
        std::iter::once((Paint::Mood(Mood::Plain), indent)).chain(pieces.iter().cloned())
    {
        if left == 0 {
            break;
        }
        let taken: String = text.chars().take(left).collect();
        left -= taken.chars().count();
        if !taken.is_empty() {
            out.push((paint, taken));
        }
    }
    out
}

/// What the screen shows of the report: the lines from `from` on that fit its height, each
/// cut at its width, with a last line that tells where one is and how to leave. It returns
/// the lines, and where the view really starts: never past the end.
pub fn frame(sections: &[Line], width: usize, height: usize, from: usize) -> (Vec<Shown>, usize) {
    let all = lines(sections, width);
    let room = height.saturating_sub(1).max(1);
    let from = from.min(all.len().saturating_sub(room));
    let mut shown: Vec<Shown> = all
        .iter()
        .skip(from)
        .take(room)
        .map(|(depth, pieces)| cut(*depth, pieces, width))
        .collect();
    let last = (from + room).min(all.len());
    let foot = format!(
        "lines {}-{last} of {}   arrows and page keys move   q ends",
        (from + 1).min(all.len()),
        all.len()
    );
    shown.push(vec![(
        Paint::Role(Role::Quiet),
        foot.chars().take(width).collect(),
    )]);
    (shown, from)
}

/// A part in the terminal's own colors, which its theme sets.
fn styled(paint: Paint, text: &str) -> String {
    let text = text.to_string();
    match paint {
        Paint::Mood(Mood::Plain) => text,
        Paint::Mood(Mood::Works) => text.with(Color::Green).to_string(),
        Paint::Mood(Mood::Waits) => text.with(Color::Yellow).to_string(),
        Paint::Mood(Mood::Fails) => text.with(Color::Red).bold().to_string(),
        Paint::Role(Role::Heading) => text.bold().to_string(),
        Paint::Role(Role::Zone) => text.with(Color::Magenta).to_string(),
        Paint::Role(Role::Task) => text.with(Color::DarkMagenta).to_string(),
        Paint::Role(Role::Host) => text.with(Color::Green).to_string(),
        Paint::Role(Role::Mac) => text.with(Color::DarkYellow).to_string(),
        Paint::Role(Role::Interface) => text.with(Color::Blue).to_string(),
        Paint::Role(Role::Object) => text.with(Color::DarkBlue).to_string(),
        Paint::Role(Role::Address) => text.with(Color::Cyan).to_string(),
        // Drawn in its line's mood: pieces never gives it as a role.
        Paint::Role(Role::Status) => text,
        Paint::Role(Role::Quiet) => text.with(Color::DarkGrey).to_string(),
    }
}

/// The terminal as the view needs it, given back as it was when this is dropped: also when
/// the program ends by an error.
struct Screen;

impl Screen {
    fn enter() -> std::io::Result<Self> {
        terminal::enable_raw_mode()?;
        execute!(
            std::io::stdout(),
            terminal::EnterAlternateScreen,
            cursor::Hide
        )?;
        Ok(Self)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            std::io::stdout(),
            cursor::Show,
            terminal::LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}

fn draw(state: &State, from: usize, color: bool) -> std::io::Result<usize> {
    let (width, height) = terminal::size()?;
    let (shown, from) = frame(
        &crate::report::report(state),
        usize::from(width),
        usize::from(height),
        from,
    );
    let mut out = std::io::stdout();
    queue!(
        out,
        cursor::MoveTo(0, 0),
        terminal::Clear(terminal::ClearType::All)
    )?;
    for (row, pieces) in shown.iter().enumerate() {
        queue!(
            out,
            cursor::MoveTo(0, u16::try_from(row).unwrap_or(u16::MAX))
        )?;
        // The terminal's own colors, and none where the environment asks for none.
        for (paint, text) in pieces {
            if color {
                write!(out, "{}", styled(*paint, text))?;
            } else {
                write!(out, "{text}")?;
            }
        }
    }
    out.flush()?;
    Ok(from)
}

/// Shows the report until a key ends it, or `stop`: then it asks the program to stop.
pub async fn show(state: State, stop: CancellationToken) -> Result<(), String> {
    let screen = Screen::enter().map_err(|error| format!("--live needs a terminal: {error}"))?;
    let color = std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
    // The keys are read on a thread of their own: reading them waits.
    let (keys_tx, mut keys) = tokio::sync::mpsc::channel::<KeyEvent>(16);
    let reading = stop.clone();
    std::thread::spawn(move || {
        while !reading.is_cancelled() {
            if crossterm::event::poll(Duration::from_millis(200)).unwrap_or(false)
                && let Ok(Event::Key(key)) = crossterm::event::read()
                // Windows tells a key's release too: a key is taken once, when pressed.
                && key.kind != crossterm::event::KeyEventKind::Release
                && keys_tx.blocking_send(key).is_err()
            {
                return;
            }
        }
    });
    let mut from = 0usize;
    loop {
        from = draw(&state, from, color)
            .map_err(|error| format!("the terminal can't be drawn on: {error}"))?;
        let page = usize::from(terminal::size().map_or(24, |(_, height)| height))
            .saturating_sub(2)
            .max(1);
        tokio::select! {
            () = stop.cancelled() => break,
            () = tokio::time::sleep(AGAIN) => {}
            key = keys.recv() => match key.map(|key| (key.code, key.modifiers)) {
                None => break,
                Some((KeyCode::Char('q') | KeyCode::Esc, _)) => break,
                Some((KeyCode::Char('c'), modifiers)) if modifiers.contains(KeyModifiers::CONTROL) => break,
                Some((KeyCode::Down | KeyCode::Char('j'), _)) => from += 1,
                Some((KeyCode::Up | KeyCode::Char('k'), _)) => from = from.saturating_sub(1),
                Some((KeyCode::PageDown | KeyCode::Char(' '), _)) => from += page,
                Some((KeyCode::PageUp, _)) => from = from.saturating_sub(page),
                Some((KeyCode::Home, _)) => from = 0,
                Some((KeyCode::End, _)) => from = usize::MAX,
                Some(_) => {}
            },
        }
    }
    drop(screen);
    stop.cancel();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sections() -> Vec<Line> {
        vec![
            Line::new("DNS: 2 names").with(vec![Line::new("lan").with(vec![
                Line::new("nas: a name that is long").mood(Mood::Works),
                Line::new("gone: no address").mood(Mood::Waits),
            ])]),
            Line::new("Resolvers: 1, 0 serving").mood(Mood::Fails),
        ]
    }

    fn text(shown: &Shown) -> String {
        shown.iter().map(|(_, text)| text.as_str()).collect()
    }

    fn paint(shown: &Shown) -> Paint {
        shown
            .last()
            .map_or(Paint::Mood(Mood::Plain), |(paint, _)| *paint)
    }

    #[test]
    fn the_screen_shows_the_lines_that_fit_from_where_one_is() {
        let (shown, from) = frame(&sections(), 80, 5, 0);
        let texts: Vec<String> = shown.iter().map(text).collect();
        assert_eq!(
            texts,
            [
                "DNS: 2 names",
                "    lan",
                "        nas: a name that is long",
                "        gone: no address",
                "lines 1-4 of 6   arrows and page keys move   q ends"
            ]
        );
        assert_eq!(
            (from, paint(&shown[2]), paint(&shown[3])),
            // A line that works is plain past its name, one that waits says so.
            (0, Paint::Mood(Mood::Plain), Paint::Mood(Mood::Waits))
        );

        // Further down, and never past the end.
        let (shown, from) = frame(&sections(), 80, 5, 1);
        assert_eq!((from, text(&shown[0]).as_str()), (1, "    lan"));
        let (shown, from) = frame(&sections(), 80, 5, usize::MAX);
        assert_eq!(from, 2);
        assert_eq!(
            (
                paint(&shown[3]),
                text(&shown[3]).as_str(),
                text(&shown[4]).as_str()
            ),
            (
                Paint::Mood(Mood::Fails),
                "Resolvers: 1, 0 serving",
                "lines 3-6 of 6   arrows and page keys move   q ends"
            )
        );
        // A screen taller than the report shows all of it.
        let (shown, from) = frame(&sections(), 80, 40, 3);
        assert_eq!((from, shown.len()), (0, 7));
    }

    #[test]
    fn a_line_is_cut_at_the_screens_width() {
        let (shown, _) = frame(&sections(), 14, 10, 0);
        assert_eq!(text(&shown[2]), "        nas: a");
        assert!(shown.iter().all(|line| text(line).chars().count() <= 14));
    }

    #[test]
    fn an_error_is_wrapped_at_the_screens_width_and_not_cut() {
        let mut error = Line::new("the server answered 401 Unauthorized: a_token_that_is_long");
        error.wraps = true;
        let sections = vec![Line::new("Sources:").with(vec![
                Line::new("wan (http): it failed").mood(Mood::Fails).with(vec![error]),
            ])];
        let (shown, _) = frame(&sections, 30, 10, 0);
        let texts: Vec<String> = shown.iter().map(text).collect();
        assert_eq!(
            texts[..6],
            [
                "Sources:",
                "    wan (http): it failed",
                "        the server answered",
                "        401 Unauthorized:",
                "        a_token_that_is_long",
                "lines 1-5 of 5   arrows and pa",
            ]
        );
        assert_eq!(
            wrapped("abcdefghijklmnopqrstuvwxy z", 10),
            ["abcdefghij", "klmnopqrst", "uvwxy z"]
        );
    }
}
