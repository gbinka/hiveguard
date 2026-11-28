//! journald priorities for the daemon's tracing output.
//!
//! Under systemd, stdout goes to journald as a stream and every line gets the
//! unit's default priority (6, info) unless it starts with an sd-daemon level
//! prefix (`<3>` … `<7>`, `SyslogLevelPrefix=yes` is the systemd default).
//! Without the prefix `journalctl -p warning` and the Agent API journal filter
//! `priority: warning` never see the daemon's WARN/ERROR lines.
//!
//! [`JournalPrefixed`] wraps a tracing event formatter and prefixes **every
//! line** of each formatted event (multi-line messages included) with the
//! prefix for the event's level. It is used only when stdout really is the
//! journal stream ([`stdout_is_journal`]); otherwise output stays plain.

use std::ffi::OsStr;
use std::fmt;

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

/// sd-daemon prefix (`sd-daemon(3)`) for a tracing level:
/// ERROR → `<3>` (err), WARN → `<4>` (warning), INFO → `<6>` (info),
/// DEBUG/TRACE → `<7>` (debug).
pub fn sd_prefix(level: &Level) -> &'static str {
    match *level {
        Level::ERROR => "<3>",
        Level::WARN => "<4>",
        Level::INFO => "<6>",
        _ => "<7>",
    }
}

/// Write `text` to `out` with `prefix` in front of every line. A trailing
/// newline does not start a new (empty) line.
pub fn prefix_lines(prefix: &str, text: &str, out: &mut impl fmt::Write) -> fmt::Result {
    for line in text.split_inclusive('\n') {
        out.write_str(prefix)?;
        out.write_str(line)?;
    }
    Ok(())
}

/// Parse `JOURNAL_STREAM` (`"<device>:<inode>"`, decimal, see systemd.exec(5)).
pub fn parse_journal_stream(value: &OsStr) -> Option<(u64, u64)> {
    let (dev, ino) = value.to_str()?.trim().split_once(':')?;
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

/// Does `JOURNAL_STREAM` name the stream identified by `fd_dev_ino`?
/// systemd.exec(5): compare it with `fstat()` of the descriptor, because the
/// variable is inherited by children whose stdout may be a pipe or a file.
pub fn is_journal_stream(journal_stream: Option<&OsStr>, fd_dev_ino: Option<(u64, u64)>) -> bool {
    match (journal_stream.and_then(parse_journal_stream), fd_dev_ino) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => false,
    }
}

/// `(st_dev, st_ino)` of the process's stdout.
#[cfg(unix)]
fn stdout_dev_ino() -> Option<(u64, u64)> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    let fd = std::io::stdout().as_fd().try_clone_to_owned().ok()?;
    let md = std::fs::File::from(fd).metadata().ok()?;
    Some((md.dev(), md.ino()))
}

#[cfg(not(unix))]
fn stdout_dev_ino() -> Option<(u64, u64)> {
    None
}

/// True when the daemon's stdout (where `tracing_subscriber::fmt` writes) is
/// connected to journald.
pub fn stdout_is_journal(journal_stream: Option<&OsStr>) -> bool {
    journal_stream.is_some() && is_journal_stream(journal_stream, stdout_dev_ino())
}

/// Event formatter that prefixes each output line of the inner formatter
/// with the sd-daemon priority of the event's level.
pub struct JournalPrefixed<F>(pub F);

impl<S, N, F> FormatEvent<S, N> for JournalPrefixed<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut buf = String::with_capacity(256);
        self.0.format_event(ctx, Writer::new(&mut buf), event)?;
        prefix_lines(sd_prefix(event.metadata().level()), &buf, &mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Mutex};

    #[test]
    fn prefixes_match_sd_daemon_levels() {
        assert_eq!(sd_prefix(&Level::ERROR), "<3>");
        assert_eq!(sd_prefix(&Level::WARN), "<4>");
        assert_eq!(sd_prefix(&Level::INFO), "<6>");
        assert_eq!(sd_prefix(&Level::DEBUG), "<7>");
        assert_eq!(sd_prefix(&Level::TRACE), "<7>");
    }

    #[test]
    fn every_line_gets_the_prefix() {
        let mut out = String::new();
        prefix_lines("<4>", "first\nsecond\n", &mut out).unwrap();
        assert_eq!(out, "<4>first\n<4>second\n");

        let mut out = String::new();
        prefix_lines("<3>", "no newline", &mut out).unwrap();
        assert_eq!(out, "<3>no newline");

        let mut out = String::new();
        prefix_lines("<3>", "", &mut out).unwrap();
        assert_eq!(out, "");
    }

    #[test]
    fn journal_stream_must_match_stdout() {
        let js = OsStr::new("8:12345");
        assert_eq!(parse_journal_stream(js), Some((8, 12345)));
        assert!(is_journal_stream(Some(js), Some((8, 12345))));
        assert!(
            !is_journal_stream(Some(js), Some((8, 99))),
            "inherited, stdout redirected"
        );
        assert!(!is_journal_stream(None, Some((8, 12345))));
        assert!(!is_journal_stream(Some(js), None));
        for bad in ["", "8", "a:b", "8:", ":1", "8:1:2"] {
            assert!(
                !is_journal_stream(Some(OsStr::new(bad)), Some((8, 1))),
                "{bad:?}"
            );
        }
    }

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Buf {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn formatted_events_carry_their_level_prefix() {
        let buf = Buf::default();
        let sink = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(Level::DEBUG)
            .event_format(JournalPrefixed(
                tracing_subscriber::fmt::format()
                    .with_ansi(false)
                    .without_time(),
            ))
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!("boom");
            tracing::warn!(bans = 3, "Snapshot saved");
            tracing::info!("started");
            tracing::debug!("details");
            tracing::warn!("line one\nline two");
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 6, "{out}");
        assert!(
            lines[0].starts_with("<3>") && lines[0].contains("ERROR") && lines[0].contains("boom")
        );
        assert!(
            lines[1].starts_with("<4>") && lines[1].contains("WARN") && lines[1].contains("bans=3")
        );
        assert!(lines[2].starts_with("<6>") && lines[2].contains("started"));
        assert!(lines[3].starts_with("<7>") && lines[3].contains("details"));
        assert!(lines[4].starts_with("<4>") && lines[4].contains("line one"));
        assert_eq!(
            lines[5], "<4>line two",
            "continuation lines keep the priority"
        );
    }
}
