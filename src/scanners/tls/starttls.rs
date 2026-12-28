//! Protocols that open in plain text and then turn to TLS: mail, directory and
//! database servers. Boab says just enough to ask for TLS and nothing more: it
//! never logs in, and an answer other than "go ahead" ends the connection.

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Most plain text read before TLS, from a server that may never stop talking.
const MAX_REPLY_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartTls {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Ldap,
    PostgreSql,
    MySql,
}

/// Protocol, name in results and error messages, prefixes, and usual ports.
type Row = (
    StartTls,
    &'static str,
    &'static [&'static str],
    &'static [u16],
);
const PROTOCOLS: [Row; 7] = [
    (StartTls::Smtp, "SMTP", &["smtp"], &[25, 587]),
    (StartTls::Imap, "IMAP", &["imap"], &[143]),
    (StartTls::Pop3, "POP3", &["pop3"], &[110]),
    (StartTls::Ftp, "FTP", &["ftp"], &[21]),
    (StartTls::Ldap, "LDAP", &["ldap"], &[389]),
    (
        StartTls::PostgreSql,
        "PostgreSQL",
        &["postgres", "postgresql"],
        &[5432],
    ),
    (StartTls::MySql, "MySQL", &["mysql", "mariadb"], &[3306]),
];

/// Prefixes for TLS from the first byte, and the port each one stands for.
const DIRECT: [(&str, u16); 7] = [
    ("tls", 443),
    ("https", 443),
    ("ldaps", 636),
    ("imaps", 993),
    ("pop3s", 995),
    ("smtps", 465),
    ("ftps", 990),
];

/// Work out `host:port`, and the protocol to speak before TLS, from a host, a
/// `host:port` or a URL. A prefix such as `postgres://` names the protocol, and
/// without one the usual port decides. An unknown prefix is left as it is.
pub(super) fn split_target(target: &str) -> (String, Option<StartTls>) {
    let (scheme, rest) = match target.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => (None, target),
    };
    let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let with_port = |port: u16| {
        let named = if rest.starts_with('[') {
            !rest.ends_with(']')
        } else {
            rest.contains(':')
        };
        if named {
            rest.to_string()
        } else {
            format!("{rest}:{port}")
        }
    };
    let Some(scheme) = scheme else {
        let address = with_port(443);
        let port = address.rsplit_once(':').and_then(|(_, p)| p.parse().ok());
        let row = PROTOCOLS
            .iter()
            .find(|r| port.is_some_and(|p| r.3.contains(&p)));
        return (address, row.map(|r| r.0));
    };
    if let Some((_, port)) = DIRECT.iter().find(|d| d.0 == scheme) {
        return (with_port(*port), None);
    }
    match PROTOCOLS.iter().find(|r| r.2.contains(&scheme.as_str())) {
        Some(row) => (with_port(row.3[0]), Some(row.0)),
        None => (target.to_string(), None),
    }
}

impl StartTls {
    pub(super) fn name(self) -> &'static str {
        PROTOCOLS
            .iter()
            .find(|r| r.0 == self)
            .map_or("", |row| row.1)
    }

    /// Ask the server to turn to TLS. On success the next byte belongs to TLS.
    pub(super) async fn negotiate<S>(self, stream: &mut S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self.ask_for_tls(stream).await {
            Ok(true) => Ok(()),
            Ok(false) => bail!("the server does not offer it"),
            Err(e) if is_closed(&e) => bail!("connection closed"),
            Err(e) => Err(e),
        }
    }

    async fn ask_for_tls<S>(self, stream: &mut S) -> Result<bool>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        Ok(match self {
            Self::Smtp => {
                expect(numbered_reply(stream).await?.0 == 220)?;
                stream.write_all(b"EHLO boab.invalid\r\n").await?;
                let (code, text) = numbered_reply(stream).await?;
                code == 250
                    && text.lines().any(|l| l.get(4..) == Some("STARTTLS"))
                    && ask(stream, b"STARTTLS\r\n").await? == 220
            }
            Self::Ftp => {
                expect(numbered_reply(stream).await?.0 == 220)?;
                ask(stream, b"AUTH TLS\r\n").await? == 234
            }
            Self::Imap => {
                expect(line(stream).await?.starts_with("* OK"))?;
                stream.write_all(b"a1 STARTTLS\r\n").await?;
                loop {
                    if let Some(result) = line(stream).await?.strip_prefix("A1 ") {
                        break result.starts_with("OK");
                    }
                }
            }
            Self::Pop3 => {
                expect(line(stream).await?.starts_with("+OK"))?;
                stream.write_all(b"STLS\r\n").await?;
                line(stream).await?.starts_with("+OK")
            }
            Self::Ldap => {
                // ExtendedRequest for StartTLS (RFC 4511, section 4.14).
                let mut request = vec![0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16];
                request.extend(b"1.3.6.1.4.1.1466.20037");
                stream.write_all(&request).await?;
                ldap_result(&ldap_message(stream).await?).context("unexpected reply")? == 0
            }
            Self::PostgreSql => {
                // SSLRequest: length 8, then the code 1234.5679.
                stream.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await?;
                let answer = stream.read_u8().await?;
                expect(matches!(answer, b'S' | b'N'))?;
                answer == b'S'
            }
            Self::MySql => {
                let header = bytes(stream, 4).await?;
                let length = usize::from(u16::from_le_bytes([header[0], header[1]]));
                expect(header[2] == 0 && length <= MAX_REPLY_BYTES)?;
                let greeting = bytes(stream, length).await?;
                let offered = mysql_capabilities(&greeting).context("unexpected reply")?;
                if offered & 0x0800 != 0 {
                    // SSLRequest: protocol 4.1, TLS and secure authentication,
                    // 16 MiB packets, UTF-8, then 23 unused bytes.
                    let mut request = vec![32, 0, 0, 1, 0x00, 0x8a, 0, 0, 0, 0, 0, 1, 33];
                    request.resize(36, 0);
                    stream.write_all(&request).await?;
                }
                offered & 0x0800 != 0
            }
        })
    }
}

fn is_closed(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof)
}

fn expect(condition: bool) -> Result<()> {
    if !condition {
        bail!("unexpected reply");
    }
    Ok(())
}

async fn bytes<S: AsyncRead + Unpin>(stream: &mut S, count: usize) -> Result<Vec<u8>> {
    let mut out = vec![0; count];
    stream.read_exact(&mut out).await?;
    Ok(out)
}

/// One line in upper case, read a byte at a time so that no TLS byte is lost.
async fn line<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String> {
    let mut out = Vec::new();
    loop {
        match stream.read_u8().await? {
            b'\n' => break,
            byte => out.push(byte),
        }
        expect(out.len() <= MAX_REPLY_BYTES)?;
    }
    let text = String::from_utf8_lossy(&out);
    Ok(text.trim_end().to_ascii_uppercase())
}

/// A reply of SMTP or FTP: `220-` starts a longer one, which `220 ` ends.
async fn numbered_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(u16, String)> {
    let mut text = String::new();
    loop {
        let next = line(stream).await?;
        let code = next
            .get(..3)
            .filter(|c| c.bytes().all(|b| b.is_ascii_digit()));
        let last = matches!(next.as_bytes().get(3), None | Some(b' '));
        expect(code.is_some() || !text.is_empty())?;
        text.push_str(&next);
        text.push('\n');
        if let (Some(code), true) = (code, last) {
            return Ok((code.parse()?, text));
        }
        expect(text.len() <= MAX_REPLY_BYTES)?;
    }
}

async fn ask<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, command: &[u8]) -> Result<u16> {
    stream.write_all(command).await?;
    Ok(numbered_reply(stream).await?.0)
}

async fn ldap_message<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let header = bytes(stream, 2).await?;
    expect(header[0] == 0x30)?;
    let length = match header[1] {
        short @ 0..=0x7f => usize::from(short),
        long @ 0x81..=0x84 => bytes(stream, usize::from(long & 0x7f))
            .await?
            .iter()
            .fold(0, |n, b| (n << 8) | usize::from(*b)),
        _ => bail!("unexpected reply"),
    };
    expect(length <= MAX_REPLY_BYTES)?;
    bytes(stream, length).await
}

/// Result code of an ExtendedResponse: message ID, then `[APPLICATION 24]`
/// holding the code as its first value.
fn ldap_result(message: &[u8]) -> Option<u8> {
    let after_id = 2 + usize::from(*message.get(1)?);
    if message.first() != Some(&0x02) || message.get(after_id) != Some(&0x78) {
        return None;
    }
    let length = *message.get(after_id + 1)?;
    let extra = if length < 0x80 { 0 } else { length & 0x7f };
    match message.get(after_id + 2 + usize::from(extra)..)? {
        [0x0a, 0x01, code, ..] => Some(*code),
        _ => None,
    }
}

/// Lower capability flags of a version 10 handshake: the version text, then a
/// connection ID (4), part of the challenge (8) and a filler (1) come first.
fn mysql_capabilities(greeting: &[u8]) -> Option<u16> {
    if greeting.first() != Some(&10) {
        return None;
    }
    let version_end = greeting.iter().position(|b| *b == 0)?;
    let flags = greeting.get(version_end + 14..version_end + 16)?;
    Some(u16::from_le_bytes([flags[0], flags[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One script for the server side of every edition's tests.
    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../tests/fixtures/starttls.json")).unwrap()
    }

    fn latin1(text: &serde_json::Value) -> Vec<u8> {
        text.as_str().unwrap().chars().map(|c| c as u8).collect()
    }

    #[test]
    fn targets_name_the_protocol_by_prefix_or_port() {
        for case in fixture()["targets"].as_array().unwrap() {
            let (address, protocol) = split_target(case["target"].as_str().unwrap());
            assert_eq!(address, case["address"], "{case}");
            assert_eq!(protocol.map(StartTls::name), case["protocol"].as_str());
        }
    }

    #[tokio::test]
    async fn conversations_ask_for_tls_and_nothing_more() {
        for case in fixture()["conversations"].as_array().unwrap() {
            let protocol = PROTOCOLS
                .iter()
                .find(|r| r.1 == case["protocol"])
                .unwrap()
                .0;
            let (mut client, mut server) = tokio::io::duplex(1 << 16);
            server.write_all(&latin1(&case["reply"])).await.unwrap();
            server.shutdown().await.unwrap();
            let result = match protocol.negotiate(&mut client).await {
                Ok(()) => "ok".to_string(),
                Err(e) => e.to_string(),
            };
            assert_eq!(result, case["result"], "{case}");
            if result == "ok" {
                assert_eq!(client.read_u8().await.unwrap(), 22, "TLS byte lost: {case}");
            }
            drop(client);
            let mut sent = Vec::new();
            server.read_to_end(&mut sent).await.unwrap();
            assert_eq!(sent, latin1(&case["sent"]), "{case}");
        }
    }
}
