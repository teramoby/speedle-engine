//! Go TIME layouts. Preserve offset and nanoseconds for SQL, while the
//! plan uses Unix() (whole seconds, including before the epoch).
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Timelike};
use once_cell::sync::Lazy;
use regex::Regex;

type Stamp = DateTime<FixedOffset>;

// On these LP64 targets time_t is i64 and struct tm has the BSD extensions.
// Keep the ABI boundary here: chrono's clock feature is intentionally absent.
#[cfg(all(
    target_pointer_width = "64",
    any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd"
    )
))]
fn zone(seconds: i64, name: Option<&str>) -> i32 {
    use std::ffi::{c_char, c_int, c_long, CStr};
    #[repr(C)]
    struct Tm {
        fields: [c_int; 9],
        gmtoff: c_long,
        zone: *const c_char,
    }
    extern "C" {
        fn localtime_r(time: *const i64, out: *mut Tm) -> *mut Tm;
    }
    let mut tm = Tm {
        fields: [0; 9],
        gmtoff: 0,
        zone: std::ptr::null(),
    };
    // SAFETY: both pointers refer to distinct live objects of the platform
    // ABI types. localtime_r writes caller-owned storage, retaining neither.
    if unsafe { localtime_r(&seconds, &mut tm) }.is_null() {
        return 0;
    }
    if let Some(expected) = name {
        // SAFETY: on success tm_zone is a libc-owned NUL-terminated name.
        if tm.zone.is_null() || unsafe { CStr::from_ptr(tm.zone) }.to_bytes() != expected.as_bytes()
        {
            return 0;
        }
    }
    tm.gmtoff as i32
}
#[cfg(not(all(
    target_pointer_width = "64",
    any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd"
    )
)))]
fn zone(_: i64, _: Option<&str>) -> i32 {
    0
}

fn local(t: NaiveDateTime, name: Option<&str>) -> Option<Stamp> {
    let approx = t.and_utc().timestamp();
    let guess = zone(approx, name);
    // Resolve the offset a second time at the estimated UTC instant, just
    // as time.Date does near a transition.
    let offset = zone(approx - i64::from(guess), name);
    let stamp = FixedOffset::east_opt(offset)?
        .from_local_datetime(&t)
        .single()?;
    if name.is_none() && offset != guess {
        return Some(stamp.with_timezone(&FixedOffset::east_opt(zone(stamp.timestamp(), None))?));
    }
    Some(stamp)
}

static ISO: Lazy<Regex> = Lazy::new(|| {
    Regex::new(concat!(
        r"^([0-9]{4}-[0-9]{2}-[0-9]{2})",
        r"(?:([ T])([0-9]{1,2})(?::([0-9]{2})",
        r"(?::([0-9]{2})(?:[.,]([0-9]+))?)?)?",
        r"(Z|[+-][0-9]{2}:?[0-9]{2})?)?$"
    ))
    .expect("valid ISO layout")
});

fn iso(s: &str) -> Option<Stamp> {
    let c = ISO.captures(s)?;
    let day = NaiveDate::parse_from_str(&c[1], "%Y-%m-%d").ok()?;
    let get = |i| c.get(i).map_or("", |m| m.as_str());
    let (sep, hh, mm, ss, frac, tz) = (get(2), get(3), get(4), get(5), get(6), get(7));
    match sep {
        "" => return local(day.and_hms_opt(0, 0, 0)?, None),
        " " if mm.is_empty() || (!tz.is_empty() && (ss.is_empty() || !tz.contains(':'))) => {
            return None
        }
        "T" if tz.is_empty() || (tz.contains(':') && ss.is_empty()) => return None,
        _ => {}
    }
    let digits = frac.len().min(9);
    let nanos = frac[..digits].parse::<u32>().unwrap_or(0) * 10_u32.pow(9 - digits as u32);
    let time = day.and_hms_nano_opt(
        hh.parse().ok()?,
        mm.parse().unwrap_or(0),
        ss.parse().unwrap_or(0),
        nanos,
    )?;
    if tz.is_empty() {
        return local(time, None);
    }
    let offset = if tz == "Z" {
        0
    } else {
        let hours = tz[1..3].parse::<i32>().ok()?;
        let minutes = tz[tz.len() - 2..].parse::<i32>().ok()?;
        if minutes > 59 {
            return None;
        }
        (hours * 3600 + minutes * 60) * if tz.starts_with('-') { -1 } else { 1 }
    };
    FixedOffset::east_opt(offset)?
        .from_local_datetime(&time)
        .single()
}

pub(crate) fn parse(s: &str) -> Option<Stamp> {
    if !s.is_ascii() || s.len() < 6 {
        return None;
    }
    if s.as_bytes()[0].is_ascii_digit() {
        if s.as_bytes()[4] == b'-' {
            return iso(s);
        }
        // Kitchen omits the date. Go defaults to January 1, year zero.
        if !(6..=7).contains(&s.len())
            || !(s.ends_with("AM") || s.ends_with("PM"))
            || s.as_bytes()[s.len() - 5] != b':'
        {
            return None;
        }
        let time = NaiveTime::parse_from_str(s, "%I:%M%p").ok()?;
        return local(NaiveDate::from_ymd_opt(0, 1, 1)?.and_time(time), None);
    }
    if s.len() < 22 || s.trim() != s {
        return None;
    }
    // ANSIC, UnixDate and RubyDate. The weekday is syntactic in Go.
    let parts: Vec<_> = s.split_ascii_whitespace().collect();
    let (weekday, mon, day, time, tz, year) = match parts.as_slice() {
        [w, m, d, t, y] => (*w, *m, *d, *t, "", *y),
        [w, m, d, t, z, y] => (*w, *m, *d, *t, *z, *y),
        _ => return None,
    };
    if !["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
        .iter()
        .any(|w| w.eq_ignore_ascii_case(weekday))
        || year.len() != 4
        || mon.len() != 3
        || day.len() > 2
    {
        return None;
    }
    let naive = NaiveDateTime::parse_from_str(
        &format!("{mon} {day} {year} {time}"),
        "%b %d %Y %H:%M:%S%.f",
    )
    .ok()?;
    if naive.nanosecond() >= 1_000_000_000 {
        return None;
    }
    if tz.is_empty() {
        return local(naive, None);
    }
    if tz.starts_with(['+', '-']) && tz.len() == 5 && day.len() == 2 {
        return DateTime::parse_from_str(&format!("{naive} {tz}"), "%Y-%m-%d %H:%M:%S%.f %z").ok();
    }
    if !matches!(tz, "ChST" | "MeST" | "WITA") {
        let valid = match tz.len() {
            3 => true,
            4 | 5 => tz.ends_with('T'),
            _ => false,
        };
        if !valid || !tz.bytes().all(|b| b.is_ascii_uppercase()) {
            return None;
        }
    }
    local(naive, Some(tz))
}

pub(crate) fn sql(t: &Stamp) -> String {
    let mut s = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    if t.nanosecond() != 0 {
        s.push_str(format!(".{:09}", t.nanosecond()).trim_end_matches('0'));
    }
    if t.offset().local_minus_utc() == 0 {
        s.push('Z')
    } else {
        s.push_str(&t.format("%z").to_string())
    }
    s
}
