/// Extracts TLS ClientHello SNI hostname (RFC 6066) from raw TLS record bytes (`0x16 0x03 ...`).
pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let payload = buf.get(5..5 + record_len.min(buf.len() - 5))?;
    if payload.len() < 4 || payload[0] != 0x01 {
        // Not ClientHello
        return None;
    }
    // Handshake header: type(1) + len(3) + client_version(2) + random(32) = 38 bytes
    let mut pos = 38;
    if pos >= payload.len() {
        return None;
    }
    // Session ID
    let sid_len = *payload.get(pos)? as usize;
    pos += 1 + sid_len;
    // Cipher Suites
    if pos + 2 > payload.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    // Compression Methods
    if pos >= payload.len() {
        return None;
    }
    let comp_len = *payload.get(pos)? as usize;
    pos += 1 + comp_len;
    // Extensions
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(payload.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let ext = &payload[pos..pos + ext_len];
            if ext.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let mut epos = 2;
            let list_end = (2 + list_len).min(ext.len());
            while epos + 3 <= list_end {
                let name_type = ext[epos];
                let name_len = u16::from_be_bytes([ext[epos + 1], ext[epos + 2]]) as usize;
                epos += 3;
                if epos + name_len > list_end {
                    break;
                }
                if name_type == 0x00 {
                    let s = std::str::from_utf8(&ext[epos..epos + name_len]).ok()?;
                    return Some(s.to_string());
                }
                epos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts `(host, port)` from an HTTP/1.x request `Host:` header (defaults to port 80).
pub fn extract_http_host(buf: &[u8]) -> Option<(String, u16)> {
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                return parse_host_port(v.trim(), 80);
            }
        }
    }
    None
}

pub fn parse_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') {
        let end = s.find(']')?;
        let host = &s[1..end];
        let port = s[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((s.to_string(), default_port))
}

pub fn looks_like_http_method(peek: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"TRAC",
    ];
    if peek.len() < 4 {
        return false;
    }
    METHODS.iter().any(|m| &peek[..4] == *m)
}
