//! Minimal DNS message parser for the sensor's query/answer capture.
//!
//! The kernel hands over raw UDP payloads that *should* be DNS (sent to
//! port 53, or read by a thread that just sent a query). Anything that does
//! not parse cleanly as a DNS message is dropped, so a stray datagram never
//! becomes a bogus DNS event.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DnsMessage {
    pub id: u16,
    /// True for a response.
    #[serde(skip)]
    pub response: bool,
    /// Response code name (NOERROR, NXDOMAIN, ...); responses only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<&'static str>,
    pub query: String,
    pub qtype: String,
    /// Addresses (A/AAAA) and names (CNAME) in the answer section.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<String>,
}

fn qtype_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        other => format!("TYPE{other}"),
    }
}

fn rcode_name(c: u8) -> &'static str {
    match c {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Read a (possibly compressed) name starting at `pos`. Returns the name
/// and the offset just past it in the original stream.
fn read_name(b: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let len = *b.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            let ptr = (u16_at(b, pos)? & 0x3fff) as usize;
            if end.is_none() {
                end = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 || ptr >= b.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = b.get(pos + 1..pos + 1 + len)?;
        // Hostnames are printable ASCII; anything else is not a query
        // we can trust.
        if !label.iter().all(|c| c.is_ascii_graphic()) {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        if labels.len() > 127 {
            return None;
        }
        pos += 1 + len;
    }
    Some((labels.join("."), end.unwrap_or(pos)))
}

/// Parse a DNS message. `None` unless it has one question and every
/// section it claims is present.
pub fn parse(b: &[u8]) -> Option<DnsMessage> {
    if b.len() < 12 {
        return None;
    }
    let id = u16_at(b, 0)?;
    let flags = u16_at(b, 2)?;
    let response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xf;
    if opcode != 0 {
        return None;
    }
    let qd = u16_at(b, 4)?;
    let an = u16_at(b, 6)?;
    if qd != 1 || (!response && an != 0) {
        return None;
    }
    let (query, mut pos) = read_name(b, 12)?;
    let qtype = u16_at(b, pos)?;
    let qclass = u16_at(b, pos + 2)?;
    if qclass != 1 && qclass != 255 {
        return None;
    }
    pos += 4;

    let mut answers = Vec::new();
    if response {
        for _ in 0..an.min(32) {
            let (_, p) = read_name(b, pos)?;
            let rtype = u16_at(b, p)?;
            let rdlen = u16_at(b, p + 8)? as usize;
            let rdata = p + 10;
            let data = b.get(rdata..rdata + rdlen)?;
            match (rtype, rdlen) {
                (1, 4) => {
                    answers.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string())
                }
                (28, 16) => {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(data);
                    answers.push(Ipv6Addr::from(a).to_string());
                }
                (5, _) => {
                    if let Some((n, _)) = read_name(b, rdata) {
                        answers.push(n);
                    }
                }
                _ => {}
            }
            pos = rdata + rdlen;
        }
    }

    Some(DnsMessage {
        id,
        response,
        rcode: response.then(|| rcode_name((flags & 0xf) as u8)),
        query,
        qtype: qtype_name(qtype),
        answers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut b = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            b.push(l.len() as u8);
            b.extend_from_slice(l.as_bytes());
        }
        b.push(0);
        b.extend_from_slice(&qtype.to_be_bytes());
        b.extend_from_slice(&[0, 1]);
        b
    }

    #[test]
    fn parses_a_query() {
        let m = parse(&query("Example.COM", 1)).unwrap();
        assert_eq!(m.query, "example.com");
        assert_eq!(m.qtype, "A");
        assert!(!m.response);
        assert_eq!(m.id, 0x1234);
        assert!(m.answers.is_empty());
    }

    #[test]
    fn parses_an_answer_with_compression_and_cname() {
        let mut b = query("www.example.com", 1);
        b[2] = 0x81; // QR + RD
        b[3] = 0x80; // RA, NOERROR
        b[7] = 2; // ANCOUNT
                  // CNAME www.example.com -> example.com (pointer to offset 16)
        b.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 16]);
        // A example.com 93.184.216.34
        b.extend_from_slice(&[0xc0, 16, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let m = parse(&b).unwrap();
        assert!(m.response);
        assert_eq!(m.rcode, Some("NOERROR"));
        assert_eq!(
            m.answers,
            vec!["example.com".to_string(), "93.184.216.34".to_string()]
        );
    }

    #[test]
    fn nxdomain_and_aaaa() {
        let mut b = query("nope.invalid", 28);
        b[2] = 0x81;
        b[3] = 0x83;
        let m = parse(&b).unwrap();
        assert_eq!(m.rcode, Some("NXDOMAIN"));
        assert_eq!(m.qtype, "AAAA");
    }

    #[test]
    fn rejects_non_dns() {
        assert!(parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
        assert!(parse(&[0u8; 8]).is_none());
        // Truncated question.
        let q = query("example.com", 1);
        assert!(parse(&q[..q.len() - 3]).is_none());
        // Pointer loop.
        let mut b = vec![0, 1, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1];
        assert!(parse(&b).is_none());
        b[13] = 200;
        assert!(parse(&b).is_none());
    }
}
