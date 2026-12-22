//! TXT content as providers take and return it.
//!
//! Cloudflare echoes TXT content back exactly as sent, quoted or not. Every other provider speaks DNS presentation
//! format on the wire (`"chunk" "chunk"`), so `DnsClient` hands them the plain value and gets the plain value back; these
//! helpers do the conversion, and `txt_plain` lets the comparisons treat a quoted and an unquoted value as equal.

/// The plain value of TXT content: unquoted when it is a quoted presentation-format string, as is otherwise.
pub fn txt_plain(content: &str) -> String {
    let trimmed = content.trim();
    if trimmed.starts_with('"') {
        txt_unquote(trimmed)
    } else {
        content.to_string()
    }
}

/// Presentation format for a plain value: quoted, escaped, in chunks of at most 255 bytes.
pub fn txt_quote(plain: &str) -> String {
    let mut out = String::new();
    let mut chunk = String::new();
    for c in plain.chars() {
        let escaped = if c == '"' || c == '\\' {
            2
        } else {
            c.len_utf8()
        };
        if chunk.len() + escaped > 255 {
            push_chunk(&mut out, &chunk);
            chunk.clear();
        }
        if c == '"' || c == '\\' {
            chunk.push('\\');
        }
        chunk.push(c);
    }
    push_chunk(&mut out, &chunk);
    out
}

fn push_chunk(out: &mut String, chunk: &str) {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push('"');
    out.push_str(chunk);
    out.push('"');
}

/// Reads one or more quoted strings (`"a" "b"`) and joins them. Understands `\"`, `\\` and `\DDD` escapes. Text outside
/// quotes is skipped.
pub fn txt_unquote(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    let mut quoted = false;
    while i < bytes.len() {
        let b = bytes[i];
        if !quoted {
            quoted = b == b'"';
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                quoted = false;
                i += 1;
            }
            b'\\' if i + 1 < bytes.len() => {
                let n = bytes[i + 1];
                if n.is_ascii_digit()
                    && i + 3 < bytes.len()
                    && bytes[i + 1..i + 4].iter().all(u8::is_ascii_digit)
                {
                    let v = (bytes[i + 1] - b'0') as u32 * 100
                        + (bytes[i + 2] - b'0') as u32 * 10
                        + (bytes[i + 3] - b'0') as u32;
                    out.push(v.min(255) as u8);
                    i += 4;
                } else {
                    out.push(n);
                    i += 2;
                }
            }
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_values_pass_through() {
        assert_eq!(txt_plain("v=spf1 -all"), "v=spf1 -all");
    }

    #[test]
    fn quoted_values_are_unquoted() {
        assert_eq!(
            txt_plain("\"cluster=home;key=A:x\""),
            "cluster=home;key=A:x"
        );
        assert_eq!(txt_plain("\"ab\" \"cd\""), "abcd");
    }

    #[test]
    fn quoting_round_trips_quotes_backslashes_and_long_values() {
        for plain in ["simple", "with \"quote\" and \\ slash", &"x".repeat(600)] {
            assert_eq!(txt_unquote(&txt_quote(plain)), plain);
        }
        assert_eq!(txt_quote(&"x".repeat(600)).matches('"').count(), 6);
    }

    #[test]
    fn decimal_escapes_are_decoded() {
        assert_eq!(txt_unquote("\"a\\032b\""), "a b");
    }
}
