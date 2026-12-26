//! Sizes, lengths of time and dates as the interface writes them, so that the
//! same amount reads the same on every screen: `26.9 GB`, `2 GB`, `2 min 15 s`,
//! `5 min ago`, `Dec 15, 2026`. A KB is 1024 bytes, as in the tools of the
//! servers the user compares them with.

const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];

/// `512 B`, `1.5 KB`, `631 MB`, `2 GB`: one decimal under 100, none if it is 0.
pub fn size(bytes: u64) -> String {
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    // What would round to 1024 of a unit is 1 of the next one.
    if v.round() >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    let number = if v < 100.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.0}")
    };
    format!("{} {}", number.strip_suffix(".0").unwrap_or(&number), UNITS[unit])
}

/// `14 s`, `2 min 15 s`, `1 h 4 min`, `3 d 4 h`: the two largest units, the
/// second one only if it isn't 0.
pub fn duration(secs: u64) -> String {
    let (big, small) = match secs {
        0..60 => ((secs, "s"), (0, "")),
        60..3600 => ((secs / 60, "min"), (secs % 60, "s")),
        3600..86_400 => ((secs / 3600, "h"), (secs % 3600 / 60, "min")),
        _ => ((secs / 86_400, "d"), (secs % 86_400 / 3600, "h")),
    };
    if small.0 == 0 {
        format!("{} {}", big.0, big.1)
    } else {
        format!("{} {} {} {}", big.0, big.1, small.0, small.1)
    }
}

/// A [`duration`] in whole minutes, for how long something has been on.
pub fn uptime(secs: u64) -> String {
    match secs / 60 {
        0 => tr!("less than a minute").into(),
        mins => duration(mins * 60),
    }
}

/// How long ago, roughly: "just now", "5 min ago", "3 h ago", "2 d ago".
pub fn ago(secs: u64) -> String {
    match secs {
        0..60 => tr!("just now").into(),
        60..3600 => tr!("{n} min ago", n = secs / 60),
        3600..86400 => tr!("{n} h ago", n = secs / 3600),
        _ => tr!("{n} d ago", n = secs / 86400),
    }
}

/// `50%`, with the space some languages put before the sign.
pub fn percent(pct: impl std::fmt::Display) -> String {
    tr!("{pct}%", pct = pct)
}

/// The months' abbreviations, in English (translated where shown).
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `(year, month, day)` in the interface's language: `Dec 15, 2026`, `15 dic 2026`.
pub fn day(date: (u32, u32, u32)) -> String {
    day_in(date, crate::i18n::tr)
}

/// A [`day`] in the language `tr` translates to ([`crate::i18n::tr`]).
fn day_in((year, month, day): (u32, u32, u32), tr: impl Fn(&'static str) -> &'static str) -> String {
    let month = month
        .checked_sub(1)
        .and_then(|m| MONTHS.get(m as usize))
        .map_or("", |m| tr(m));
    crate::i18n::fill(
        tr("{month} {day}, {year}"),
        &[
            ("month", month.to_string()),
            ("day", day.to_string()),
            ("year", year.to_string()),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::{MONTHS, ago, day_in, duration, size, uptime};
    use crate::i18n::{Lang, tr_in};

    #[test]
    fn sizes_have_no_empty_decimal() {
        for (bytes, text) in [
            (0, "0 B"),
            (512, "512 B"),
            (1536, "1.5 KB"),
            (650 << 20, "650 MB"),
            (64_276_070, "61.3 MB"),
            (2 << 30, "2 GB"),
            (128 << 30, "128 GB"),
            (3 << 40, "3 TB"),
        ] {
            assert_eq!(size(bytes), text);
        }
    }

    /// Just under a unit, the size is written in that unit and never as
    /// 1024 of the one below.
    #[test]
    fn sizes_round_up_into_the_next_unit() {
        for (bytes, text) in [
            (1023, "1023 B"),
            (1024, "1 KB"),
            (1_048_063, "1023 KB"),
            (1_048_064, "1 MB"),
            (1_048_575, "1 MB"),
            ((1 << 30) - 1, "1 GB"),
            ((1 << 40) - 1, "1 TB"),
            (102_348, "99.9 KB"),
            (102_400, "100 KB"),
            (2000 << 40, "2000 TB"),
        ] {
            assert_eq!(size(bytes), text, "{bytes}");
        }
    }

    #[test]
    fn durations_take_two_units() {
        for (secs, text) in [
            (4, "4 s"),
            (120, "2 min"),
            (135, "2 min 15 s"),
            (3840, "1 h 4 min"),
            (3 * 86_400 + 4 * 3600 + 59, "3 d 4 h"),
        ] {
            assert_eq!(duration(secs), text);
        }
        assert_eq!(uptime(135), "2 min");
        assert_eq!(uptime(5 * 3600 + 12 * 60 + 9), "5 h 12 min");
    }

    #[test]
    fn time_since() {
        assert_eq!(ago(0), tr!("just now"));
        assert_eq!(ago(59), tr!("just now"));
        assert_eq!(ago(60), tr!("{n} min ago", n = 1));
        assert_eq!(ago(3599), tr!("{n} min ago", n = 59));
        assert_eq!(ago(7200), tr!("{n} h ago", n = 2));
        assert_eq!(ago(3 * 86400 + 5), tr!("{n} d ago", n = 3));
    }

    #[test]
    fn dates_in_each_language() {
        let en = |s| tr_in(Lang::English, s);
        let es = |s| tr_in(Lang::Spanish, s);
        assert_eq!(day_in((2026, 12, 15), en), "Dec 15, 2026");
        assert_eq!(day_in((2026, 12, 15), es), "15 dic 2026");
        assert_eq!(day_in((2027, 1, 5), en), "Jan 5, 2027");
        assert_eq!(day_in((2027, 1, 5), es), "5 ene 2027");
        assert_eq!(day_in((2026, 9, 1), es), "1 sept 2026");
        // Every month has its Spanish abbreviation.
        for m in MONTHS {
            let t = es(m);
            assert!(t != m && t.chars().all(char::is_lowercase), "{m} → {t}");
        }
    }
}
