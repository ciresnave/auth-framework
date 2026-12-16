// SPDX-License-Identifier: MIT OR Apache-2.0
//! Helpers for stored timestamps.

use jiff::Timestamp;

/// Parses a saved time. Earlier releases could save times up to 9999-12-31, past
/// jiff's maximum; those become [`Timestamp::MAX`].
pub(crate) fn parse_saved(text: &str) -> Option<Timestamp> {
    text.parse().ok().or_else(|| {
        let past_the_maximum = text.starts_with("9999-12-3")
            && text
                .get(..19)
                .is_some_and(|t| t.parse::<jiff::civil::DateTime>().is_ok());
        past_the_maximum.then_some(Timestamp::MAX)
    })
}

/// [`parse_saved`] for `#[serde(deserialize_with)]`.
pub(crate) fn saved_timestamp<'de, D>(deserializer: D) -> Result<Timestamp, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let text = <String as serde::Deserialize>::deserialize(deserializer)?;
    parse_saved(&text).ok_or_else(|| serde::de::Error::custom("invalid timestamp"))
}

/// Writes a time the way earlier releases did (`Z`, and 0, 3, 6 or 9 fraction digits), so
/// stored records and the checksums over them do not change.
pub(crate) fn serialize_timestamp<S>(time: &Timestamp, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let utc = jiff::tz::TimeZone::UTC.to_datetime(*time);
    let nanos = utc.subsec_nanosecond();
    let fraction = if nanos == 0 {
        String::new()
    } else if nanos % 1_000_000 == 0 {
        format!(".{:03}", nanos / 1_000_000)
    } else if nanos % 1_000 == 0 {
        format!(".{:06}", nanos / 1_000)
    } else {
        format!(".{nanos:09}")
    };
    serializer.collect_str(&format_args!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{fraction}Z",
        utc.year(),
        utc.month(),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
    ))
}

/// [`saved_timestamp`] for an optional time (`null` or absent is `None`).
pub(crate) fn saved_option_timestamp<'de, D>(deserializer: D) -> Result<Option<Timestamp>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let text = <Option<String> as serde::Deserialize>::deserialize(deserializer)?;
    text.map(|t| parse_saved(&t).ok_or_else(|| serde::de::Error::custom("invalid timestamp")))
        .transpose()
}

/// [`serialize_timestamp`] for an optional time.
pub(crate) fn serialize_option_timestamp<S>(
    time: &Option<Timestamp>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match time {
        Some(t) => serialize_timestamp(t, serializer),
        None => serializer.serialize_none(),
    }
}

/// `start` plus `lifetime`, ending at [`Timestamp::MAX`] rather than overflowing.
pub(crate) fn saturating_after(start: Timestamp, lifetime: std::time::Duration) -> Timestamp {
    start.checked_add(lifetime).unwrap_or(Timestamp::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_saved_by_earlier_releases_still_load() {
        for saved in [
            "2026-01-02T03:04:05.123456789Z",
            "2026-01-02T03:04:05+00:00",
        ] {
            assert!(parse_saved(saved).is_some(), "{saved}");
        }
        assert_eq!(parse_saved("9999-12-31T23:59:59Z"), Some(Timestamp::MAX));
        assert_eq!(parse_saved("9999-12-31Tnonsense"), None);
        assert_eq!(parse_saved("not a time"), None);
    }

    #[test]
    fn times_are_written_as_earlier_releases_wrote_them() {
        #[derive(serde::Serialize)]
        struct Saved(#[serde(serialize_with = "serialize_timestamp")] Timestamp);
        for text in [
            "2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05.120Z",
            "2026-01-02T03:04:05.000100Z",
            "2026-01-02T03:04:05.123456789Z",
        ] {
            // chrono wrote fractions in groups of 3, 6 or 9 digits and nothing for whole seconds,
            // which is what each sample above is.
            assert_eq!(
                serde_json::to_string(&Saved(text.parse().unwrap())).unwrap(),
                format!("\"{text}\""),
            );
        }
    }

    #[test]
    fn an_oversized_lifetime_ends_at_the_latest_time() {
        let now = Timestamp::now();
        assert_eq!(
            saturating_after(now, std::time::Duration::MAX),
            Timestamp::MAX
        );
    }
}
