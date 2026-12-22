//! `x-clouduler.schedule`: run a service on a cron schedule. See
//! `docs/content/reference/stack-spec.mdx`.

use std::time::Duration;

use jiff::civil;
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// How long a run may take when `timeout` is not set.
pub const DEFAULT_JOB_TIMEOUT: Duration = Duration::from_secs(3600);
/// The longest `timeout` a schedule may ask for.
pub const MAX_JOB_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 3600);
/// How late a run may still start when `catchup` is not set.
pub const DEFAULT_JOB_CATCHUP: Duration = Duration::from_secs(300);
/// The shortest `catchup`: the leader looks for due runs every few seconds.
pub const MIN_JOB_CATCHUP: Duration = Duration::from_secs(30);
/// The longest `catchup`.
pub const MAX_JOB_CATCHUP: Duration = Duration::from_secs(24 * 3600);

/// A service's `x-clouduler.schedule`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// Standard five field cron (`minute hour day-of-month month day-of-week`)
    /// or one of `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`.
    pub cron: String,
    /// IANA time zone the cron fields are read in. UTC when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Name of one of this service's `actions`, run in its running container
    /// on each tick. Without it the service is a job: its container is started
    /// for each run and runs to completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// A run still going after this long is stopped and counts as failed.
    /// Default one hour.
    #[serde(
        default,
        with = "humantime_serde::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout: Option<Duration>,
    /// How late a run may still start, for a tick the cluster missed while it
    /// was down or changing leader. Later ones are dropped. Default five
    /// minutes.
    #[serde(
        default,
        with = "humantime_serde::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub catchup: Option<Duration>,
}

impl super::Service {
    /// The schedule, when this service has one.
    pub fn schedule(&self) -> Option<&Schedule> {
        self.x_clouduler.as_ref()?.schedule.as_ref()
    }

    /// Scheduled with no `action`: the container is started for each run and
    /// is not kept running between them.
    pub fn is_job(&self) -> bool {
        self.schedule().is_some_and(|s| s.action.is_none())
    }
}

impl Schedule {
    pub fn timeout(&self) -> Duration {
        self.timeout.unwrap_or(DEFAULT_JOB_TIMEOUT)
    }

    pub fn catchup(&self) -> Duration {
        self.catchup.unwrap_or(DEFAULT_JOB_CATCHUP)
    }

    /// Why this schedule is unusable, or the compiled form.
    pub fn compile(&self) -> Result<Compiled, String> {
        let tz = match self.timezone.as_deref() {
            None | Some("") => TimeZone::UTC,
            Some(name) => TimeZone::get(name).map_err(|_| {
                format!("{name:?} is not a known IANA time zone, for example Europe/Paris")
            })?,
        };
        Ok(Compiled {
            cron: Cron::parse(&self.cron)?,
            tz,
        })
    }

    /// Checks everything that does not need the rest of the stack.
    pub fn check(&self) -> Result<(), String> {
        self.compile()?;
        if let Some(t) = self.timeout {
            if t < Duration::from_secs(1) || t > MAX_JOB_TIMEOUT {
                return Err("timeout must be between 1s and 7d".into());
            }
        }
        if let Some(c) = self.catchup {
            if !(MIN_JOB_CATCHUP..=MAX_JOB_CATCHUP).contains(&c) {
                return Err("catchup must be between 30s and 24h".into());
            }
        }
        Ok(())
    }
}

/// A schedule ready to answer "when next".
#[derive(Debug, Clone)]
pub struct Compiled {
    cron: Cron,
    tz: TimeZone,
}

impl Compiled {
    /// The first scheduled minute strictly after `after` (unix seconds), or
    /// `None` when the expression never matches (`0 0 31 2 *`).
    pub fn next_after(&self, after: i64) -> Option<i64> {
        let start = Timestamp::from_second(after)
            .ok()?
            .to_zoned(self.tz.clone());
        let mut date = start.date();
        // Eight years cover a leap day that falls on a given weekday.
        for _ in 0..(366 * 8) {
            if self.cron.day_matches(date) {
                let mut best: Option<i64> = None;
                for hour in self.cron.hours() {
                    for minute in self.cron.minutes() {
                        let ambiguous =
                            self.tz
                                .to_ambiguous_zoned(date.at(hour as i8, minute as i8, 0, 0));
                        let folded = matches!(ambiguous.offset(), AmbiguousOffset::Fold { .. });
                        let Ok(zoned) = ambiguous.clone().compatible() else {
                            continue;
                        };
                        let mut found = vec![zoned.timestamp().as_second()];
                        // An hour that happens twice: a job pinned to an hour runs once, one
                        // that runs every hour runs in both, as cron does.
                        if folded && self.cron.hours_any {
                            if let Ok(later) = ambiguous.later() {
                                found.push(later.timestamp().as_second());
                            }
                        }
                        for ts in found.into_iter().filter(|ts| *ts > after) {
                            best = Some(best.map_or(ts, |b| b.min(ts)));
                        }
                    }
                }
                if best.is_some() {
                    return best;
                }
            }
            date = date.tomorrow().ok()?;
        }
        None
    }

    /// The latest scheduled minute in `(after, until]`, if any.
    pub fn latest_in(&self, after: i64, until: i64) -> Option<i64> {
        let mut latest = None;
        let mut cursor = after;
        while let Some(next) = self.next_after(cursor) {
            if next > until {
                break;
            }
            latest = Some(next);
            cursor = next;
        }
        latest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cron {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    days_any: bool,
    weekdays_any: bool,
    /// The hour field is a `*` or `*/n`: the job is not tied to a particular hour.
    hours_any: bool,
}

impl Cron {
    fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let expanded = match text {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            other if other.starts_with('@') => {
                return Err(format!(
                    "{other} is not known, use @hourly, @daily, @weekly, @monthly or @yearly"
                ))
            }
            other => other,
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields[..] else {
            return Err(format!(
                "cron needs five fields (minute hour day month weekday), got {}",
                fields.len()
            ));
        };
        let months_names = [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ];
        let day_names = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        let (minutes, _) = field("minute", minute, 0, 59, &[])?;
        let (hours, hours_any) = field("hour", hour, 0, 23, &[])?;
        let (days, days_any) = field("day", day, 1, 31, &[])?;
        let (months, _) = field("month", month, 1, 12, &months_names)?;
        let (mut weekdays, weekdays_any) = field("weekday", weekday, 0, 7, &day_names)?;
        // 7 is Sunday too.
        if weekdays & (1 << 7) != 0 {
            weekdays |= 1;
        }
        Ok(Self {
            minutes,
            hours: hours as u32,
            days: days as u32,
            months: months as u16,
            weekdays: (weekdays & 0x7f) as u8,
            days_any,
            weekdays_any,
            hours_any,
        })
    }

    fn minutes(&self) -> impl Iterator<Item = u32> + '_ {
        (0..60).filter(|m| self.minutes & (1 << m) != 0)
    }

    fn hours(&self) -> impl Iterator<Item = u32> + '_ {
        (0..24).filter(|h| self.hours & (1 << h) != 0)
    }

    /// Month and day rules; when both day fields are restricted either may match, as in vixie cron.
    fn day_matches(&self, date: civil::Date) -> bool {
        if self.months & (1 << date.month()) == 0 {
            return false;
        }
        let day = self.days & (1 << date.day()) != 0;
        let weekday = self.weekdays & (1 << date.weekday().to_sunday_zero_offset()) != 0;
        match (self.days_any, self.weekdays_any) {
            (false, false) => day || weekday,
            (false, true) => day,
            (true, false) => weekday,
            (true, true) => true,
        }
    }
}

/// One cron field as a bitmask over `min..=max`, and whether it was a bare `*`.
fn field(
    name: &str,
    text: &str,
    min: u32,
    max: u32,
    names: &[&str],
) -> Result<(u64, bool), String> {
    let value = |s: &str| -> Result<u32, String> {
        if let Some(i) = names.iter().position(|n| n.eq_ignore_ascii_case(s)) {
            // Month names count from 1, weekday names from 0.
            return Ok(i as u32 + if min == 1 { 1 } else { 0 });
        }
        s.parse::<u32>()
            .ok()
            .filter(|v| (min..=max).contains(v))
            .ok_or_else(|| format!("{name}: {s:?} is not a number from {min} to {max}"))
    };
    let mut mask = 0u64;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (
                r,
                s.parse::<u32>()
                    .ok()
                    .filter(|s| *s > 0)
                    .ok_or_else(|| format!("{name}: step {s:?} is not a positive number"))?,
            ),
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (value(a)?, value(b)?)
        } else {
            let v = value(range)?;
            (v, if part.contains('/') { max } else { v })
        };
        if lo > hi {
            return Err(format!("{name}: range {range:?} runs backwards"));
        }
        let mut v = lo;
        while v <= hi {
            mask |= 1 << v;
            v += step;
        }
    }
    // Weekday 7 is only an alias; a lone `*` over 0..=7 still sets bit 7 harmlessly.
    Ok((mask, text == "*" || text.starts_with("*/")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> i64 {
        s.parse::<Timestamp>().unwrap().as_second()
    }

    fn sched(cron: &str, tz: Option<&str>) -> Compiled {
        Schedule {
            cron: cron.into(),
            timezone: tz.map(String::from),
            action: None,
            timeout: None,
            catchup: None,
        }
        .compile()
        .unwrap()
    }

    #[test]
    fn a_nightly_job_fires_at_the_next_matching_minute() {
        let s = sched("30 3 * * *", None);
        assert_eq!(
            s.next_after(at("2026-01-01T00:00:00Z")),
            Some(at("2026-01-01T03:30:00Z"))
        );
        assert_eq!(
            s.next_after(at("2026-01-01T03:30:00Z")),
            Some(at("2026-01-02T03:30:00Z"))
        );
    }

    #[test]
    fn steps_ranges_lists_and_names_work() {
        let s = sched("*/15 9-10 * jan,feb mon-fri", None);
        // 2026-01-05 is a Monday.
        assert_eq!(
            s.next_after(at("2026-01-05T09:00:00Z")),
            Some(at("2026-01-05T09:15:00Z"))
        );
        assert_eq!(
            s.next_after(at("2026-01-05T10:45:00Z")),
            Some(at("2026-01-06T09:00:00Z"))
        );
        // Saturday 10th is skipped.
        assert_eq!(
            s.next_after(at("2026-01-09T10:45:00Z")),
            Some(at("2026-01-12T09:00:00Z"))
        );
        assert_eq!(
            s.next_after(at("2026-02-27T10:45:00Z")),
            Some(at("2027-01-01T09:00:00Z"))
        );
    }

    #[test]
    fn day_of_month_and_weekday_are_ored_when_both_are_set() {
        let s = sched("0 0 13 * fri", None);
        // Friday the 2nd comes before the 13th.
        assert_eq!(
            s.next_after(at("2026-01-01T00:00:00Z")),
            Some(at("2026-01-02T00:00:00Z"))
        );
        assert_eq!(
            s.next_after(at("2026-01-09T00:00:00Z")),
            Some(at("2026-01-13T00:00:00Z"))
        );
    }

    #[test]
    fn aliases_and_sunday_seven() {
        assert_eq!(
            sched("@hourly", None).next_after(at("2026-01-01T00:10:00Z")),
            Some(at("2026-01-01T01:00:00Z"))
        );
        assert_eq!(
            sched("@weekly", None).next_after(at("2026-01-01T00:00:00Z")),
            Some(at("2026-01-04T00:00:00Z"))
        );
        assert_eq!(
            sched("0 0 * * 7", None).next_after(at("2026-01-01T00:00:00Z")),
            Some(at("2026-01-04T00:00:00Z"))
        );
    }

    #[test]
    fn the_time_zone_moves_the_tick() {
        let s = sched("0 3 * * *", Some("Europe/Paris"));
        assert_eq!(
            s.next_after(at("2026-01-01T00:00:00Z")),
            Some(at("2026-01-01T02:00:00Z"))
        );
        assert_eq!(
            s.next_after(at("2026-07-01T00:00:00Z")),
            Some(at("2026-07-01T01:00:00Z"))
        );
    }

    #[test]
    fn a_time_inside_a_dst_gap_still_fires_once() {
        // 02:30 does not exist in Paris on 2026-03-29.
        let s = sched("30 2 * * *", Some("Europe/Paris"));
        let next = s.next_after(at("2026-03-28T12:00:00Z")).unwrap();
        assert_eq!(next, at("2026-03-29T01:30:00Z"));
        assert_eq!(s.next_after(next), Some(at("2026-03-30T00:30:00Z")));
    }

    #[test]
    fn a_time_repeated_by_dst_fires_once() {
        // 02:30 happens twice in Paris on 2026-10-25.
        let s = sched("30 2 * * *", Some("Europe/Paris"));
        let first = s.next_after(at("2026-10-24T12:00:00Z")).unwrap();
        let second = s.next_after(first).unwrap();
        // The repeated hour is not fired twice: the next tick is a day later.
        assert_eq!(second - first, 25 * 3600);
    }

    #[test]
    fn an_hourly_job_runs_in_both_occurrences_of_a_repeated_hour() {
        // 02:00 to 03:00 happens twice in Paris on 2026-10-25.
        let s = sched("30 * * * *", Some("Europe/Paris"));
        let a = s.next_after(at("2026-10-25T00:00:00Z")).unwrap();
        assert_eq!(a, at("2026-10-25T00:30:00Z"));
        let b = s.next_after(a).unwrap();
        assert_eq!(b, at("2026-10-25T01:30:00Z"));
        let c = s.next_after(b).unwrap();
        assert_eq!(c, at("2026-10-25T02:30:00Z"));
        // Every minute inside the fold keeps its order.
        let every = sched("*/30 * * * *", Some("Europe/Paris"));
        let mut t = at("2026-10-24T23:59:00Z");
        let mut n = 0;
        while t < at("2026-10-25T03:00:00Z") {
            let next = every.next_after(t).unwrap();
            assert_eq!(next - t, if n == 0 { 60 } else { 1800 });
            t = next;
            n += 1;
        }
    }

    #[test]
    fn latest_in_collapses_missed_ticks() {
        let s = sched("*/10 * * * *", None);
        let from = at("2026-01-01T00:00:00Z");
        assert_eq!(
            s.latest_in(from, at("2026-01-01T00:35:00Z")),
            Some(at("2026-01-01T00:30:00Z"))
        );
        assert_eq!(s.latest_in(from, at("2026-01-01T00:05:00Z")), None);
    }

    #[test]
    fn an_impossible_date_never_fires() {
        assert_eq!(
            sched("0 0 31 2 *", None).next_after(at("2026-01-01T00:00:00Z")),
            None
        );
    }

    #[test]
    fn bad_input_is_explained() {
        for (cron, tz) in [
            ("* * * *", None),
            ("61 * * * *", None),
            ("*/0 * * * *", None),
            ("5-1 * * * *", None),
            ("0 0 * foo *", None),
            ("@sometimes", None),
            ("0 0 * * *", Some("Mars/Base")),
        ] {
            let s = Schedule {
                cron: cron.into(),
                timezone: tz.map(String::from),
                action: None,
                timeout: None,
                catchup: None,
            };
            assert!(s.check().is_err(), "{cron} {tz:?}");
        }
    }
}
