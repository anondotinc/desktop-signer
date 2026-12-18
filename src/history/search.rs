//! Search the current decrypted snapshot in place. Never index raw requests,
//! persist a search term or copy a log into application-wide state.
use super::*;
use std::ops::RangeInclusive;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Period {
    #[default]
    Any,
    Today,
    Week,
    Month,
    Custom,
}

#[derive(Default)]
pub(super) struct Filters {
    pub(super) query: String,
    pub(super) status: Option<Outcome>,
    pub(super) date: Period,
    pub(super) from: String,
    pub(super) through: String,
}

// A hash can identify the request or a signed transaction. Tell the user
// which field matched without copying values into another index.
pub(super) struct Hit<'a> {
    pub(super) index: usize,
    pub(super) detail: Option<&'a str>,
}

const DAY: u64 = 86_400;

fn utc_day(seconds: u64) -> i64 {
    // Even u64::MAX seconds fits in i64 days. Signed bounds let a calendar
    // range cross the epoch without wrapping or rejecting pre-1970 input.
    (seconds / DAY) as i64
}

fn parse_day(text: &str) -> Option<i64> {
    if text.len() != 10
        || !text.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
    {
        return None;
    }
    let year = text[..4].parse().ok()?;
    let month = text[5..7].parse::<u8>().ok()?.try_into().ok()?;
    let day = text[8..].parse().ok()?;
    let date = ::time::Date::from_calendar_date(year, month, day).ok()?;
    Some(date.midnight().assume_utc().unix_timestamp() / DAY as i64)
}

impl Filters {
    pub(super) fn active(&self) -> bool {
        !self.query.trim().is_empty() || self.status.is_some() || self.date != Period::Any
    }

    fn days(&self, today: i64) -> Result<RangeInclusive<i64>> {
        Ok(match self.date {
            Period::Any => i64::MIN..=i64::MAX,
            Period::Today => today..=today,
            Period::Week => today - 6..=today,
            Period::Month => today - 29..=today,
            Period::Custom => {
                let bound = |text: &str, open| match text.trim() {
                    "" => Ok(open),
                    date => parse_day(date).ok_or("Enter a valid date as YYYY-MM-DD."),
                };
                let start = bound(&self.from, i64::MIN)?;
                let end = bound(&self.through, i64::MAX)?;
                if start > end {
                    return Err("From must be on or before Through.");
                }
                start..=end
            }
        })
    }

    pub(super) fn matches<'a>(&self, log: &'a Log, now: u64) -> Result<Vec<Hit<'a>>> {
        let days = self.days(utc_day(now))?;
        let text = self.query.trim();
        let date = parse_day(text);
        let digits = hex_query(text);
        let hex = digits.as_ref().map(|s| s.as_str());
        // Iterate in append order. A clock correction can move timestamps
        // backwards, and the view expands cards by their original index.
        Ok(log
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                let day = utc_day(entry.at);
                if self.status.is_some_and(|s| s != entry.outcome) || !days.contains(&day) {
                    return None;
                }
                let label = |s: &str| contains(s, text);
                let summary = text.is_empty()
                    || date == Some(day)
                    || label(entry.outcome.label())
                    || label(entry.outcome_label())
                    || label(&entry.title)
                    || entry.network.as_deref().is_some_and(label);
                let detail = if summary {
                    None
                } else {
                    Some(matched_detail(entry, text, hex)?)
                };
                Some(Hit { index, detail })
            })
            .collect())
    }
}

fn unprefixed(value: &str) -> &str {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value)
}

// The fingerprint is displayed in groups of eight with line breaks. Keep
// leading zeros and the entire query. A longer paste must never match a prefix.
fn hex_query(text: &str) -> Option<Zeroizing<String>> {
    let text = unprefixed(text);
    if text.is_empty() {
        return None;
    }
    let mut digits = Zeroizing::new(String::with_capacity(64));
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        if !c.is_ascii_hexdigit() || digits.len() == 64 {
            return None;
        }
        digits.push(c);
    }
    (!digits.is_empty()).then_some(digits)
}

fn contains(value: &str, term: &str) -> bool {
    !term.is_empty()
        && value
            .as_bytes()
            .windows(term.len())
            .any(|part| part.eq_ignore_ascii_case(term.as_bytes()))
}

fn matched_detail<'a>(entry: &'a Entry, text: &str, hex: Option<&str>) -> Option<&'a str> {
    let identifier = |s: &str| hex.is_some_and(|q| contains(unprefixed(s), q));
    if entry.fingerprint.as_deref().is_some_and(identifier) {
        return Some("Request fingerprint");
    }
    // Even an inconsistent record must never expose private step data.
    if entry.private
        || !matches!(
            entry.kind,
            Some(ReviewKind::Transaction | ReviewKind::Bundle | ReviewKind::Delegation)
        )
    {
        return None;
    }
    if entry.transaction_hash.as_deref().is_some_and(identifier) {
        return Some("Signed transaction hash");
    }
    for step in &entry.steps {
        if contains(&step.title, text) {
            return Some(&step.title);
        }
        if hex.is_some() {
            for (name, value) in &step.fields {
                let address = unprefixed(value);
                if address.len() == 40
                    && address.as_bytes().iter().all(u8::is_ascii_hexdigit)
                    && identifier(address)
                {
                    return Some(match name.as_str() {
                        "To" => "Recipient address",
                        "From" => "Sender address",
                        _ => name,
                    });
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARCH: u64 = 1_709_251_200; // 2024-03-01 00:00 UTC

    impl Filters {
        fn indices(&self, log: &Log, now: u64) -> Result<Vec<usize>> {
            Ok(self
                .matches(log, now)?
                .iter()
                .map(|hit| hit.index)
                .collect())
        }
    }

    fn entry(at: u64) -> Entry {
        Entry {
            at,
            route: Route::File,
            outcome: Outcome::Approved,
            kind: Some(ReviewKind::Transaction),
            title: "Send".into(),
            network: Some("Ethereum · Chain 1".into()),
            client: None,
            fingerprint: None,
            transaction_hash: None,
            step_count: 1,
            steps: vec![],
            private: false,
        }
    }

    fn log(entries: Vec<Entry>) -> Log {
        Log {
            entries,
            paused: false,
        }
    }

    #[test]
    fn periods_include_whole_utc_days_and_keep_original_indices() {
        let records = log([
            MARCH + DAY,
            MARCH,
            MARCH + DAY - 1,
            MARCH - 6 * DAY,
            MARCH - 6 * DAY - 1,
            MARCH - 29 * DAY,
            MARCH - 29 * DAY - 1,
        ]
        .map(entry)
        .into());
        let mut filters = Filters::default();
        assert!(!filters.active());
        for (period, expected) in [
            (Period::Any, vec![0, 1, 2, 3, 4, 5, 6]),
            (Period::Today, vec![1, 2]),
            (Period::Week, vec![1, 2, 3]),
            (Period::Month, vec![1, 2, 3, 4, 5]),
        ] {
            filters.date = period;
            assert_eq!(filters.indices(&records, MARCH + 1).unwrap(), expected);
        }
    }

    #[test]
    fn custom_dates_accept_open_ends_and_validate_the_calendar() {
        let records = log([MARCH, MARCH - 1, MARCH - DAY, MARCH - DAY - 1]
            .map(entry)
            .into());
        let mut filters = Filters {
            date: Period::Custom,
            ..Default::default()
        };
        assert_eq!(filters.indices(&records, 0).unwrap(), [0, 1, 2, 3]);
        filters.through = " 2024-02-29 ".into();
        assert_eq!(filters.indices(&records, 0).unwrap(), [1, 2, 3]);
        filters.from = "2024-02-29".into();
        assert_eq!(filters.indices(&records, 0).unwrap(), [1, 2]);
        filters.through.clear();
        assert_eq!(filters.indices(&records, 0).unwrap(), [0, 1, 2]);
        filters.through = "2024-02-28".into();
        assert!(filters.indices(&records, 0).is_err());
        for date in [
            "2023-02-29",
            "2024-13-01",
            "2024-2-01",
            "2024-0é-01",
            "2024-02-30",
        ] {
            filters.through = date.into();
            assert!(filters.indices(&records, 0).is_err());
        }
    }

    #[test]
    fn search_combines_status_badge_day_and_text_without_sorting() {
        let mut shared = entry(MARCH);
        shared.kind = Some(ReviewKind::Account);
        shared.title = "Share account".into();
        let mut rejected = entry(MARCH);
        rejected.outcome = Outcome::Rejected;
        let records = log(vec![shared, entry(MARCH - 1), rejected, entry(MARCH)]);
        let mut filters = Filters::default();
        for (query, expected) in [
            ("  ApProVed ", vec![0, 1, 3]),
            ("SIGNED", vec![1, 3]),
            ("shared", vec![0]),
            ("Rejected", vec![2]),
            ("2024-02-29", vec![1]),
        ] {
            filters.query = query.into();
            assert!(filters.active());
            assert_eq!(filters.indices(&records, MARCH).unwrap(), expected);
        }
        filters.date = Period::Today;
        filters.status = Some(Outcome::Approved);
        filters.query = "Send".into();
        assert_eq!(filters.indices(&records, MARCH).unwrap(), [3]);
        filters.query = "eThEreUm".into();
        assert_eq!(filters.indices(&records, MARCH).unwrap(), [0, 3]);
    }

    #[test]
    fn full_and_partial_hex_work_without_searching_private_steps() {
        let mut public = entry(MARCH);
        public.transaction_hash = Some(format!("0x{}", "Aa12cDEF".repeat(8)));
        public.steps.push(Step {
            title: "Transfer".into(),
            amount: None,
            fields: vec![("Spender".into(), format!("0x{}BeEf90aB", "0".repeat(32)))],
        });
        // Deliberately retain the same step in a malformed private record.
        let mut private = public.clone();
        private.private = true;
        private.kind = Some(ReviewKind::Private);
        private.title = "Private transaction".into();
        private.fingerprint = Some("0fa345Bc".repeat(8));
        let records = log(vec![private, public]);
        let indices = |query: &str| {
            Filters {
                query: query.into(),
                ..Default::default()
            }
            .indices(&records, MARCH)
            .unwrap()
        };
        for query in [
            " 0X000bEEF90AB ",
            "ef90Ab",
            "0Xaa12cd",
            "cdefAA12",
            "transfer",
        ] {
            assert_eq!(indices(query), [1]);
        }
        assert_eq!(indices("0x0FA345bc 0fa345BC\n0fa345bc"), [0]);
        assert_eq!(indices(&"Aa12cDEF".repeat(8)), [1]);
        assert!(indices(&format!("{}0", "Aa12cDEF".repeat(8))).is_empty());
        assert!(indices("0x").is_empty());
    }
}
