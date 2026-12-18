//! Plaintext copies of the selected summaries. Project explicit fields so a
//! future addition to the encrypted log never appears in exports by default.
use super::*;
use ::time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Format {
    #[default]
    Csv,
    Json,
}

impl Format {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Csv => "CSV",
            Self::Json => "JSON",
        }
    }

    pub(super) fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }
}

const ERROR: &str = "Could not encode Activity.";
const HEADER: &[u8] = b"timestamp_utc,status,badge,request_type,title,network,route,unverified_client,transaction_hash,request_fingerprint,step_count,amount,from,to,spender,steps\r\n";

#[derive(Serialize)]
struct PublicStep<'a> {
    title: &'a str,
    amount: Option<&'a str>,
    // An ordered list preserves repeated labels in the review.
    fields: Vec<(&'a str, &'a str)>,
}

#[derive(Serialize)]
struct Row<'a> {
    timestamp_utc: String,
    status: &'static str,
    badge: &'static str,
    request_type: Option<&'static str>,
    title: &'a str,
    network: Option<&'a str>,
    route: &'static str,
    unverified_client: Option<&'a str>,
    transaction_hash: Option<&'a str>,
    request_fingerprint: Option<&'a str>,
    step_count: usize,
    amount: Option<&'a str>,
    from: Option<&'a str>,
    to: Option<&'a str>,
    spender: Option<&'a str>,
    steps: Vec<PublicStep<'a>>,
}

impl<'a> Row<'a> {
    fn new(entry: &'a Entry) -> Result<Self> {
        use ReviewKind::*;
        let timestamp_utc = i64::try_from(entry.at)
            .ok()
            .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
            .and_then(|t| t.format(&Rfc3339).ok())
            .ok_or("A saved review has an invalid date.")?;
        let kind = match entry.kind {
            None => None,
            _ if entry.outcome == Outcome::Blocked => None,
            _ if entry.private => Some(Private),
            kind => kind,
        };
        let request_type = kind.map(|k| match k {
            Account => "Account sharing",
            ViewingKey => "Viewing key export",
            Transaction => "Public transaction",
            Bundle => "Bundle",
            Delegation => "Delegation",
            Private => "Private transaction",
            Setup => "Account setup",
            SignIn => "Sign-in",
            Message => "Message",
        });
        let public = matches!(kind, Some(Transaction | Bundle | Delegation));
        let steps: Vec<_> = entry
            .steps
            .iter()
            .take(if public { STEP_LIMIT } else { 0 })
            .map(|s| PublicStep {
                title: &s.title,
                amount: s.amount.as_deref(),
                fields: s
                    .fields
                    .iter()
                    .filter(|(name, _)| public_field(name))
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect(),
            })
            .collect();
        // A partial bundle with just one saved step has no single destination.
        let single = match (&steps[..], entry.step_count) {
            ([step], 1) => Some(step),
            _ => None,
        };
        let field = |wanted: &str| {
            single?
                .fields
                .iter()
                .find(|(name, _)| *name == wanted)
                .map(|pair| pair.1)
        };
        let signed = kind == Some(Transaction) && entry.outcome == Outcome::Approved;
        Ok(Self {
            timestamp_utc,
            status: entry.outcome.label(),
            badge: entry.outcome_label(),
            request_type,
            title: match kind {
                None => "Blocked request",
                Some(Private) => "Private transaction",
                _ => &entry.title,
            },
            network: kind.and(entry.network.as_deref()),
            route: entry.route.label(),
            unverified_client: kind.and(entry.client.as_deref()),
            transaction_hash: if signed {
                entry.transaction_hash.as_deref()
            } else {
                None
            },
            request_fingerprint: kind.and(entry.fingerprint.as_deref()),
            step_count: if kind.is_some() { entry.step_count } else { 0 },
            amount: single.and_then(|s| s.amount),
            from: field("From"),
            to: field("To"),
            spender: field("Spender"),
            steps,
        })
    }

    fn csv(&self, out: &mut Vec<u8>) -> Result<()> {
        let count = self.step_count.to_string();
        let steps = Zeroizing::new(serde_json::to_string(&self.steps).map_err(|_| ERROR)?);
        for (i, value) in [
            &self.timestamp_utc,
            self.status,
            self.badge,
            self.request_type.unwrap_or_default(),
            self.title,
            self.network.unwrap_or_default(),
            self.route,
            self.unverified_client.unwrap_or_default(),
            self.transaction_hash.unwrap_or_default(),
            self.request_fingerprint.unwrap_or_default(),
            &count,
            self.amount.unwrap_or_default(),
            self.from.unwrap_or_default(),
            self.to.unwrap_or_default(),
            self.spender.unwrap_or_default(),
            &steps,
        ]
        .into_iter()
        .enumerate()
        {
            if i > 0 {
                out.push(b',');
            }
            cell(out, value);
        }
        out.extend_from_slice(b"\r\n");
        Ok(())
    }
}

fn cell(out: &mut Vec<u8>, value: &str) {
    out.push(b'"');
    // Quoting alone does not prevent a spreadsheet from evaluating formulas.
    // Protect leading whitespace too, since importers may trim before parsing.
    if value.starts_with(|c: char| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠' | '\u{feff}' | '\u{200b}'
            )
    }) {
        out.push(b'\'');
    }
    for b in value.bytes() {
        if b == b'"' {
            out.push(b'"');
        }
        out.push(b);
    }
    out.push(b'"');
}

pub(super) fn encode<'a>(
    format: Format,
    entries: impl Iterator<Item = &'a Entry>,
) -> Result<Zeroizing<Vec<u8>>> {
    let rows = entries.map(Row::new).collect::<Result<Vec<_>>>()?;
    if rows.is_empty() {
        return Err("Select at least one review to export.");
    }
    // Each stored summary is at most 8 KiB. Allow for CSV quote doubling,
    // headers and the single-step columns without growing a plaintext buffer.
    let mut out = Zeroizing::new(Vec::with_capacity(rows.len() * 18 * 1024));
    match format {
        Format::Json => serde_json::to_writer(&mut *out, &rows).map_err(|_| ERROR)?,
        Format::Csv => {
            out.extend_from_slice(HEADER);
            for row in rows {
                row.csv(&mut out)?;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Entry {
        Entry {
            at: 1_709_251_199,
            route: Route::File,
            outcome: Outcome::Approved,
            kind: Some(ReviewKind::Transaction),
            title: "Send".into(),
            network: Some("Network, \"A\"".into()),
            client: Some("Extension".into()),
            fingerprint: Some("ab".repeat(32)),
            transaction_hash: Some(format!("0x{}", "cd".repeat(32))),
            step_count: 1,
            steps: vec![Step {
                title: "Send".into(),
                amount: Some("42 Ω".into()),
                fields: vec![
                    ("From".into(), "Sender".into()),
                    ("To".into(), "Recipient".into()),
                    ("Spender".into(), "Contract".into()),
                    ("Nonce".into(), "1".into()),
                    ("Nonce".into(), "2".into()),
                    ("Unlisted".into(), "hidden-field".into()),
                ],
            }],
            private: false,
        }
    }

    #[test]
    fn export_preserves_input_order_and_complete_steps() {
        let public = sample();
        let mut bundle = public.clone();
        bundle.kind = Some(ReviewKind::Bundle);
        bundle.step_count = 3;
        bundle.outcome = Outcome::Rejected;
        let entries = [bundle, public];
        let json = encode(Format::Json, entries.iter()).unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 2);
        assert_eq!(rows[0]["status"], "Rejected");
        assert_eq!(rows[0]["step_count"], 3);
        assert!(
            rows[0]["amount"].is_null()
                && rows[0]["to"].is_null()
                && rows[0]["transaction_hash"].is_null()
        );
        assert_eq!(rows[1]["timestamp_utc"], "2024-02-29T23:59:59Z");
        assert_eq!(rows[1]["badge"], "Signed");
        assert_eq!(rows[1]["from"], "Sender");
        assert_eq!(rows[1]["to"], "Recipient");
        assert_eq!(rows[1]["spender"], "Contract");
        assert_eq!(
            rows[1]["transaction_hash"],
            entries[1].transaction_hash.as_deref().unwrap()
        );
        assert_eq!(
            rows[1]["request_fingerprint"],
            entries[1].fingerprint.as_deref().unwrap()
        );
        assert_eq!(rows[1]["steps"][0]["fields"][4][1], "2");
        assert_eq!(rows[1]["steps"][0]["fields"].as_array().unwrap().len(), 5);
        let output = encode(Format::Csv, entries.iter()).unwrap();
        let csv = std::str::from_utf8(&output).unwrap();
        assert!(csv.starts_with(std::str::from_utf8(HEADER).unwrap()));
        assert_eq!(csv.matches("\r\n").count(), 3);
        assert!(csv.contains("\"Network, \"\"A\"\"\""));
        assert!(csv.contains("\"42 Ω\",\"Sender\",\"Recipient\",\"Contract\",\"[{\"\"title\"\""));
        assert!(!csv.contains("hidden-field"));
    }

    #[test]
    fn exports_refuse_empty_and_never_reveal_private_or_unexpected_steps() {
        for format in [Format::Csv, Format::Json] {
            assert!(encode(format, std::iter::empty()).is_err());
            let mut entry = sample();
            for (kind, private) in [
                (Some(ReviewKind::Transaction), true),
                (Some(ReviewKind::Private), false),
                (Some(ReviewKind::ViewingKey), false),
                (Some(ReviewKind::Message), false),
                (None, false),
            ] {
                entry.kind = kind;
                entry.private = private;
                let bytes = encode(format, std::iter::once(&entry)).unwrap();
                let text = std::str::from_utf8(&bytes).unwrap();
                for hidden in [
                    "Sender",
                    "Recipient",
                    "42 Ω",
                    "Contract",
                    "0xcdcd",
                    "paused",
                ] {
                    assert!(!text.contains(hidden));
                }
            }
        }
    }

    #[test]
    fn csv_escapes_separators_and_protects_spreadsheet_cells() {
        for input in [
            "=1",
            "+1",
            "-1",
            "@x",
            "\t=1",
            "  +1",
            "\n=1",
            "\r=1",
            "\u{feff}@x",
            "＝1",
            "＠x",
        ] {
            let mut out = Vec::new();
            cell(&mut out, input);
            assert_eq!(out, format!("\"'{input}\"").as_bytes());
        }
        let mut out = Vec::new();
        cell(&mut out, "α,\"one\"\r\nβ");
        assert_eq!(out, "\"α,\"\"one\"\"\r\nβ\"".as_bytes());
    }
}
