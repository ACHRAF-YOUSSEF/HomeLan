//! Wall-clock helpers: RFC 3339 UTC formatting without a datetime
//! dependency. Shared by the CLI history writer and (later) the engine,
//! which stamps scan results it serves over its command API.

/// Current wall-clock time as an RFC 3339 UTC string.
#[must_use]
pub fn now_rfc3339() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        // Clock skew before the epoch: degrade to t=0 rather than panic.
        .unwrap_or(0);
    unix_to_rfc3339(seconds)
}

/// Converts a Unix timestamp (seconds since the epoch, possibly negative)
/// into an RFC 3339 UTC string such as `2033-05-18T03:33:20Z`.
///
/// Hand-rolled on purpose: no `chrono` dependency is needed for a single
/// conversion per scan. The calendar maths uses floor division so negative
/// timestamps (pre-epoch) behave sanely too; leap seconds are ignored, as RFC
/// 3339 requires them to be.
#[must_use]
pub fn unix_to_rfc3339(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (year, month, day) = year_month_day(days);

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Days from 1970-01-01 to January 1st of year `y` (proleptic Gregorian).
fn start_of_year(y: i64) -> i64 {
    let leap_upto = |n: i64| n.div_euclid(4) - n.div_euclid(100) + n.div_euclid(400);
    (y - 1970) * 365 + leap_upto(y - 1) - leap_upto(1969)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Converts a day offset since the Unix epoch into `(year, month, day)`.
fn year_month_day(days: i64) -> (i64, u32, u32) {
    // Rough guess that can be off by at most one year; correct it below.
    let mut year = 1970 + days.div_euclid(365);
    while start_of_year(year + 1) <= days {
        year += 1;
    }
    while start_of_year(year) > days {
        year -= 1;
    }

    let day_of_year = days - start_of_year(year); // zero-based
    let month_lengths: [i64; 12] = if is_leap(year) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };

    // Cumulative month starts; find the last month whose start <= day.
    let mut month = 0usize;
    let mut cumulative = 0i64;
    for (index, length) in month_lengths.iter().enumerate() {
        if day_of_year >= cumulative + *length && index < 11 {
            cumulative += *length;
            month = index + 1;
        } else {
            break;
        }
    }

    let mut month_start = 0i64;
    for length in &month_lengths[..month] {
        month_start += length;
    }

    (
        year,
        u32::try_from(month + 1).unwrap_or(1),
        (day_of_year - month_start) as u32 + 1,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_conversion_matches_known_values() {
        // Fixtures verified against GNU coreutils `date -u -d @<secs>`.
        assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(1_000_000), "1970-01-12T13:46:40Z");
        assert_eq!(unix_to_rfc3339(2_000_000_000), "2033-05-18T03:33:20Z");
    }

    #[test]
    fn timestamp_handles_leap_day_and_pre_epoch() {
        // 2024-01-07T00:00:00Z was verified with GNU date.
        assert_eq!(unix_to_rfc3339(86_400 * 19_729), "2024-01-07T00:00:00Z");

        // One second before the epoch.
        assert_eq!(unix_to_rfc3339(-1), "1969-12-31T23:59:59Z");

        // 2024-02-29 exists (leap year); 1900-02-29 does not. Anchor verified
        // with GNU date: `date -u -d @1709251199` -> 2024-02-29T23:59:59Z.
        assert_eq!(unix_to_rfc3339(1_709_251_199), "2024-02-29T23:59:59Z");
    }
}
