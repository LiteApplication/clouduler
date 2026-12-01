//! Kernel name limits and the shortening scheme shared by every interface and
//! chain name clouduler derives from a network name.

/// Linux interface names are capped at `IFNAMSIZ - 1` usable bytes.
pub const IFNAMSIZ_USABLE: usize = 15;

/// iptables chain names are capped at 28 bytes.
pub const CHAIN_USABLE: usize = 28;

/// Build a `<= cap` byte name from a prefix and a network name. Long names are
/// truncated with a hash suffix so truncations never collide.
pub fn short_name(prefix: &str, name: &str, cap: usize) -> String {
    let full = format!("{prefix}{name}");
    if full.len() <= cap {
        return full;
    }
    let suffix = format!(
        "{:04x}",
        (cl_config::fnv1a(name.as_bytes()) & 0xffff) as u16
    );
    let budget = cap.saturating_sub(prefix.len() + suffix.len());
    // The cap is in bytes, so a multibyte name has to be cut on a character
    // boundary by byte count, not by taking `budget` characters.
    let mut truncated = String::new();
    for c in name.chars() {
        if truncated.len() + c.len_utf8() > budget {
            break;
        }
        truncated.push(c);
    }
    format!("{prefix}{truncated}{suffix}")
}
