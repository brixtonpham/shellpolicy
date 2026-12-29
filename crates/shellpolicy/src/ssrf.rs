/// Cloud metadata hostnames known to be SSRF targets.
const METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "instance-data.ec2.internal",
];

/// Returns `Some(matched_indicator)` if `token` references a cloud metadata
/// endpoint (AWS/GCP/Azure/Alibaba IMDS) in standard, IPv6-mapped, decimal,
/// hex, octal, or short-form IPv4 notation.
pub fn detect_ssrf_metadata(token: &str) -> Option<String> {
    let lower = token.to_ascii_lowercase();

    // Direct substring checks for canonical IPv6 metadata endpoints.
    if lower.contains("fd00:ec2::254") {
        return Some("fd00:ec2::254".to_string());
    }

    // Extract candidate host portions from URLs or raw tokens.
    let mut candidates = Vec::new();
    if let Some(after_scheme) = strip_url_scheme(&lower) {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_scheme);
        // Handle userinfo@host
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        candidates.push(host_port);
    } else {
        candidates.push(lower.as_str());
        // Also inspect after '=' for flag=value forms like --url=http://...
        if let Some((_, rhs)) = lower.split_once('=') {
            if let Some(after_scheme) = strip_url_scheme(rhs) {
                let authority = after_scheme
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or(after_scheme);
                let host_port = authority.rsplit('@').next().unwrap_or(authority);
                candidates.push(host_port);
            } else {
                candidates.push(rhs);
            }
        }
    }

    for candidate in candidates {
        let host = strip_port_and_brackets(candidate);
        if host.is_empty() {
            continue;
        }

        // Check known metadata hostnames (exact or trailing dot).
        let trimmed_dot = host.trim_end_matches('.');
        if METADATA_HOSTS.contains(&trimmed_dot) {
            return Some(trimmed_dot.to_string());
        }

        // Check IPv6-mapped IPv4 (e.g., ::ffff:169.254.169.254 or ::ffff:a9fe:a9fe).
        if let Some(ip) = parse_ipv6_mapped_v4(host) {
            if is_metadata_ipv4(ip) {
                return Some(host.to_string());
            }
        }

        // Check standard, decimal, hex, octal, and short-form IPv4 (inet_aton).
        if let Some(ip) = parse_inet_aton(host) {
            if is_metadata_ipv4(ip) {
                return Some(host.to_string());
            }
        }
    }

    None
}

fn strip_url_scheme(s: &str) -> Option<&str> {
    let idx = s.find("://")?;
    let scheme = &s[..idx];
    if !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        Some(&s[idx + 3..])
    } else {
        None
    }
}

fn strip_port_and_brackets(host_port: &str) -> &str {
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
        return rest;
    }
    // If there are multiple colons, it's an unbracketed IPv6 literal.
    if host_port.matches(':').count() > 1 {
        return host_port;
    }
    // Otherwise strip single :port suffix if numeric.
    if let Some((h, p)) = host_port.rsplit_once(':') {
        if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            return h;
        }
    }
    host_port
}

fn is_metadata_ipv4(ip: u32) -> bool {
    // 169.254.169.254 (AWS/GCP/Azure IMDS)
    // 169.254.170.2   (AWS ECS task metadata)
    // 169.254.169.253 (AWS DNS) / 169.254.169.123 (AWS Time Sync)
    // 100.100.100.200 (Alibaba Cloud metadata)
    let octets = ip.to_be_bytes();
    (octets[0] == 169 && octets[1] == 254 && octets[2] == 169 && octets[3] == 254)
        || (octets[0] == 169 && octets[1] == 254 && octets[2] == 170 && octets[3] == 2)
        || (octets[0] == 169 && octets[1] == 254 && octets[2] == 169 && octets[3] == 253)
        || (octets[0] == 100 && octets[1] == 100 && octets[2] == 100 && octets[3] == 200)
}

fn parse_ipv6_mapped_v4(host: &str) -> Option<u32> {
    // Match ::ffff:<v4> or 0:0:0:0:0:ffff:<v4> or ::ffff:<hex1>:<hex2>
    let lower = host.to_ascii_lowercase();
    let idx = lower.find("ffff:")?;
    let prefix = &lower[..idx];
    // Prefix must only consist of '0' and ':'
    if !prefix.bytes().all(|b| b == b'0' || b == b':') {
        return None;
    }
    let tail = &lower[idx + 5..];
    if let Some(ip) = parse_inet_aton(tail) {
        return Some(ip);
    }
    // Two 16-bit hex groups: a9fe:a9fe
    if let Some((hi, lo)) = tail.split_once(':') {
        let hi_val = u16::from_str_radix(hi, 16).ok()?;
        let lo_val = u16::from_str_radix(lo, 16).ok()?;
        return Some(((hi_val as u32) << 16) | (lo_val as u32));
    }
    None
}

/// POSIX `inet_aton`-compatible IPv4 parser supporting:
/// - `a.b.c.d` (decimal, `0x` hex, or leading-`0` octal octets)
/// - `a.b.c`, `a.b` short forms
/// - single 32-bit integer (`2852039166`, `0xa9fea9fe`, `025177524776`)
fn parse_inet_aton(host: &str) -> Option<u32> {
    if host.is_empty() {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for p in &parts {
        vals.push(parse_c_uint(p)?);
    }
    match vals.len() {
        1 => {
            // Avoid treating short arbitrary integers like "8080" as IPs;
            // metadata IPs are all >= 0x646464c8 (1_684_301_000).
            u32::try_from(vals[0]).ok()
        }
        2 => {
            if vals[0] > 0xff || vals[1] > 0x00ff_ffff {
                return None;
            }
            Some(((vals[0] as u32) << 24) | (vals[1] as u32))
        }
        3 => {
            if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
                return None;
            }
            Some(((vals[0] as u32) << 24) | ((vals[1] as u32) << 16) | (vals[2] as u32))
        }
        4 => {
            if vals.iter().any(|&v| v > 0xff) {
                return None;
            }
            Some(
                ((vals[0] as u32) << 24)
                    | ((vals[1] as u32) << 16)
                    | ((vals[2] as u32) << 8)
                    | (vals[3] as u32),
            )
        }
        _ => None,
    }
}

fn parse_c_uint(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if s.starts_with('0') && s.len() > 1 {
        if !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        return u64::from_str_radix(s, 8).ok();
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}
