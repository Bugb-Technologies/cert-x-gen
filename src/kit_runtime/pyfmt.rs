//! Python's `str()`, `repr()`, `float()`, `int()` and `format(x, 'g')` over JSON values, so a
//! ported reason or comparison reads exactly as the Python engine wrote it.

use serde_json::{Number, Value};

use super::triage::py_repr;

/// Python `repr(float)`: the shortest round-trip digits, in exponent form outside
/// `1e-4 <= |x| < 1e16`.
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf" } else { "-inf" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let negative = mantissa.starts_with('-');
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if negative { "-" } else { "" };
    if (-4..16).contains(&exp) {
        let body = if exp >= 0 {
            let point = exp as usize + 1;
            let mut int = digits.clone();
            while int.len() < point {
                int.push('0');
            }
            let (whole, frac) = int.split_at(point);
            format!("{whole}.{}", if frac.is_empty() { "0" } else { frac })
        } else {
            format!("0.{}{digits}", "0".repeat((-exp - 1) as usize))
        };
        return format!("{sign}{body}");
    }
    let mantissa = mantissa.trim_start_matches('-');
    format!(
        "{sign}{mantissa}e{}{:02}",
        if exp < 0 { '-' } else { '+' },
        exp.abs()
    )
}

fn number(n: &Number) -> String {
    if n.is_f64() {
        float_repr(n.as_f64().unwrap_or_default())
    } else {
        n.to_string()
    }
}

fn write(v: &Value, repr: bool, out: &mut String) {
    match v {
        Value::Null => out.push_str("None"),
        Value::Bool(true) => out.push_str("True"),
        Value::Bool(false) => out.push_str("False"),
        Value::Number(n) => out.push_str(&number(n)),
        Value::String(s) if repr => out.push_str(&py_repr(s)),
        Value::String(s) => out.push_str(s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write(item, true, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&py_repr(k));
                out.push_str(": ");
                write(item, true, out);
            }
            out.push('}');
        }
    }
}

/// Python `str(value)` for a value that came from JSON.
pub fn str_of(v: &Value) -> String {
    let mut out = String::new();
    write(v, false, &mut out);
    out
}

/// Python `repr(value)` for a value that came from JSON.
pub fn repr_of(v: &Value) -> String {
    let mut out = String::new();
    write(v, true, &mut out);
    out
}

/// Python `float(text)`: surrounding whitespace, `inf`/`nan` spellings and underscores
/// between digits are accepted.
fn float_text(text: &str) -> Option<f64> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let bytes = t.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'_' {
            let before = i.checked_sub(1).map(|j| bytes[j].is_ascii_digit());
            let after = bytes.get(i + 1).map(u8::is_ascii_digit);
            if before != Some(true) || after != Some(true) {
                return None;
            }
        }
    }
    let t = t.replace('_', "");
    let unsigned = t.trim_start_matches(['+', '-']);
    if t.len() - unsigned.len() > 1 {
        return None;
    }
    let lower = unsigned.to_lowercase();
    if matches!(lower.as_str(), "inf" | "infinity" | "nan") {
        let v = if lower == "nan" {
            f64::NAN
        } else {
            f64::INFINITY
        };
        return Some(if t.starts_with('-') { -v } else { v });
    }
    if !unsigned
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-'))
    {
        return None;
    }
    t.parse().ok()
}

/// Python `float(value)`, or `None` where it raises.
pub fn float_of(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        Value::String(s) => float_text(s),
        _ => None,
    }
}

/// Python `int(value)`, or `None` where it raises.
pub fn int_of(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite())
                .map(|f| f.trunc() as i64)
        }),
        Value::Bool(b) => Some(i64::from(*b)),
        Value::String(s) => {
            let t = s.trim();
            let bytes = t.as_bytes();
            for (i, b) in bytes.iter().enumerate() {
                if *b == b'_' {
                    let before = i.checked_sub(1).map(|j| bytes[j].is_ascii_digit());
                    let after = bytes.get(i + 1).map(u8::is_ascii_digit);
                    if before != Some(true) || after != Some(true) {
                        return None;
                    }
                }
            }
            let t = t.replace('_', "");
            let digits = t.trim_start_matches(['+', '-']);
            if digits.is_empty()
                || t.len() - digits.len() > 1
                || !digits.chars().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            t.parse().ok()
        }
        _ => None,
    }
}

/// Python `format(f, 'g')`: six significant digits, trailing zeros removed.
pub fn g(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf" } else { "-inf" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.into();
    }
    let sci = format!("{f:.5e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let strip = |s: &str| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    };
    if (-4..6).contains(&exp) {
        return strip(&format!("{f:.*}", (5 - exp) as usize));
    }
    format!(
        "{}e{}{:02}",
        strip(mantissa),
        if exp < 0 { '-' } else { '+' },
        exp.abs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn floats_print_as_python_prints_them() {
        for (f, want) in [
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e16, "1e+16"),
            (1.5e-5, "1.5e-05"),
            (0.0001, "0.0001"),
            (123456789.5, "123456789.5"),
            (-2.5, "-2.5"),
            (1e100, "1e+100"),
        ] {
            assert_eq!(float_repr(f), want);
        }
        for (f, want) in [
            (100.0, "100"),
            (2.5, "2.5"),
            (1234567.0, "1.23457e+06"),
            (0.00001, "1e-05"),
            (999999.5, "1e+06"),
            (0.5, "0.5"),
            (-3.0, "-3"),
        ] {
            assert_eq!(g(f), want);
        }
        assert_eq!(
            str_of(&json!({"a": [1, "x", null, true, 2.0]})),
            "{'a': [1, 'x', None, True, 2.0]}"
        );
        assert_eq!(float_of(&json!(" 1_000.5 ")), Some(1000.5));
        assert_eq!(float_of(&json!("1__0")), None);
        assert_eq!(int_of(&json!(" 403 ")), Some(403));
        assert_eq!(int_of(&json!("4.0")), None);
        assert_eq!(int_of(&json!(403.7)), Some(403));
    }
}
