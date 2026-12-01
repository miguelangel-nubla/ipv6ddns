//! The report in the terminal, with `--live`: the same tree as the page and the text, drawn
//! again as the state changes, in place of the log.

use std::io::Write as _;
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::style::{Color, Stylize};
use crossterm::{cursor, execute, queue, terminal};
use tokio_util::sync::CancellationToken;

use crate::app::State;
use crate::report::{Line, Mood};

/// How often the report is drawn again.
const AGAIN: Duration = Duration::from_secs(1);

/// The lines of the report, each with how far in it is and how it is doing.
fn lines(sections: &[Line]) -> Vec<(usize, Mood, String)> {
    fn walk(line: &Line, depth: usize, out: &mut Vec<(usize, Mood, String)>) {
        out.push((depth, line.mood, line.text.trim_end().to_string()));
        for under in &line.under {
            walk(under, depth + 1, out);
        }
    }
    let mut out = Vec::new();
    for (i, section) in sections.iter().enumerate() {
        if i > 0 {
            out.push((0, Mood::Plain, String::new()));
        }
        walk(section, 0, &mut out);
    }
    out
}

/// What the screen shows of the report: the lines from `from` on that fit its height, each
/// cut at its width, with a last line that tells where one is and how to leave. It returns
/// the lines, and where the view really starts: never past the end.
pub fn frame(
    sections: &[Line],
    width: usize,
    height: usize,
    from: usize,
) -> (Vec<(Mood, String)>, usize) {
    let all = lines(sections);
    let room = height.saturating_sub(1).max(1);
    let from = from.min(all.len().saturating_sub(room));
    let mut shown: Vec<(Mood, String)> = all
        .iter()
        .skip(from)
        .take(room)
        .map(|(depth, mood, text)| {
            let line: String = format!("{}{text}", "    ".repeat(*depth))
                .chars()
                .take(width)
                .collect();
            (*mood, line)
        })
        .collect();
    let last = (from + room).min(all.len());
    let foot = format!(
        "lines {}-{last} of {}   arrows and page keys move   q ends",
        (from + 1).min(all.len()),
        all.len()
    );
    shown.push((Mood::Plain, foot.chars().take(width).collect()));
    (shown, from)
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
    for (row, (mood, text)) in shown.iter().enumerate() {
        queue!(
            out,
            cursor::MoveTo(0, u16::try_from(row).unwrap_or(u16::MAX))
        )?;
        // The terminal's own colors, and none where the environment asks for none.
        let styled = match (color, mood) {
            (true, Mood::Works) => text.clone().with(Color::Green).to_string(),
            (true, Mood::Waits) => text.clone().with(Color::Yellow).to_string(),
            (true, Mood::Fails) => text.clone().with(Color::Red).bold().to_string(),
            _ => text.clone(),
        };
        write!(out, "{styled}")?;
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
        let line = |text: &str, mood: Mood, under: Vec<Line>| Line {
            text: text.to_string(),
            mood,
            under,
        };
        vec![
            line(
                "DNS: 2 names",
                Mood::Plain,
                vec![line(
                    "lan",
                    Mood::Plain,
                    vec![
                        line("nas: a name that is long", Mood::Works, vec![]),
                        line("gone: no address", Mood::Waits, vec![]),
                    ],
                )],
            ),
            line("Resolvers: 1, 0 serving", Mood::Fails, vec![]),
        ]
    }

    #[test]
    fn the_screen_shows_the_lines_that_fit_from_where_one_is() {
        let (shown, from) = frame(&sections(), 80, 5, 0);
        let texts: Vec<&str> = shown.iter().map(|(_, text)| text.as_str()).collect();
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
            (from, shown[2].0, shown[3].0),
            (0, Mood::Works, Mood::Waits)
        );

        // Further down, and never past the end.
        let (shown, from) = frame(&sections(), 80, 5, 1);
        assert_eq!((from, shown[0].1.as_str()), (1, "    lan"));
        let (shown, from) = frame(&sections(), 80, 5, usize::MAX);
        assert_eq!(from, 2);
        assert_eq!(
            (shown[3].0, shown[3].1.as_str(), shown[4].1.as_str()),
            (
                Mood::Fails,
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
        assert_eq!(shown[2].1, "        nas: a");
        assert!(shown.iter().all(|(_, text)| text.chars().count() <= 14));
    }
}
