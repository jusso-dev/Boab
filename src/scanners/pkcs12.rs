//! PKCS#12 keystore reader (RFC 7292, and PBMAC1 from RFC 9579).
//!
//! Lists the entries of a store: certificates, and the alias of each key. A
//! private or secret key is told apart by its bag and its labels, so its
//! encrypted bytes are never decrypted. Only the parts that hold certificates
//! are, because most tools encrypt those too.

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

/// Nested structures and key derivation rounds that a real store stays within.
const MAX_DEPTH: usize = 32;
const MAX_ITERATIONS: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkcs12Error {
    /// The password is wrong or missing, or the file is damaged.
    Unreadable,
    /// The store uses an algorithm that this reader does not know.
    Unsupported,
}

impl std::fmt::Display for Pkcs12Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unreadable => {
                "not a readable PKCS#12 store (wrong or missing password, or damaged file)"
            }
            Self::Unsupported => {
                "PKCS#12 store uses encryption that Boab cannot read; convert it with a current OpenSSL or keytool"
            }
        })
    }
}

impl std::error::Error for Pkcs12Error {}

type Result<T> = std::result::Result<T, Pkcs12Error>;
use Pkcs12Error::{Unreadable, Unsupported};

pub struct Pkcs12Entry {
    pub alias: String,
    pub entry_type: &'static str,
    /// Positions in [`Pkcs12Store::certificates`], the entry's own first.
    pub chain: Vec<usize>,
}

pub struct Pkcs12Store {
    /// `None` when the store has no integrity check. One that fails is an error.
    pub integrity_verified: Option<bool>,
    /// Every certificate in the store, in file order.
    pub certificates: Vec<Vec<u8>>,
    /// Sorted by alias.
    pub entries: Vec<Pkcs12Entry>,
}

pub fn parse(bytes: &[u8], password: &str) -> Result<Pkcs12Store> {
    match read(bytes, Password::Text(password)) {
        // An empty password can also be written as no password at all.
        Err(e) if password.is_empty() => read(bytes, Password::Absent).map_err(|_| e),
        result => result,
    }
}

#[derive(Clone, Copy)]
enum Password<'a> {
    Text(&'a str),
    Absent,
}

impl Password<'_> {
    fn utf8(&self) -> &[u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Absent => &[],
        }
    }

    /// Big-endian UTF-16 with a terminator (RFC 7292, B.1).
    fn utf16(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::Text(text) => text
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_be_bytes)
                .collect(),
            Self::Absent => Vec::new(),
        })
    }
}

/// One BER element: its tag, its contents, and what follows it.
struct Element<'a> {
    tag: u8,
    body: &'a [u8],
    rest: &'a [u8],
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const INTEGER: u8 = 0x02;
const OCTETS: u8 = 0x04;
const BMP_STRING: u8 = 0x1e;
const CONTEXT_0: u8 = 0xa0;

/// Some tools write indefinite lengths, which end with two zero bytes.
fn element(b: &[u8], depth: usize) -> Result<Element<'_>> {
    let (tag, first) = match b {
        [tag, first, ..] if tag & 0x1f != 0x1f => (*tag, *first),
        _ => return Err(Unreadable),
    };
    if first == 0x80 {
        if depth == 0 || tag & 0x20 == 0 {
            return Err(Unreadable);
        }
        let mut rest = &b[2..];
        while !rest.starts_with(&[0, 0]) {
            rest = element(rest, depth - 1)?.rest;
        }
        let end = b.len() - rest.len();
        return Ok(Element {
            tag,
            body: &b[2..end],
            rest: &rest[2..],
        });
    }
    let (start, length) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let count = usize::from(first & 0x7f);
        if count > 4 {
            return Err(Unreadable);
        }
        let digits = b.get(2..2 + count).ok_or(Unreadable)?;
        let length = digits.iter().fold(0, |n, d| (n << 8) | usize::from(*d));
        (2 + count, length)
    };
    let end = start.checked_add(length).ok_or(Unreadable)?;
    Ok(Element {
        tag,
        body: b.get(start..end).ok_or(Unreadable)?,
        rest: &b[end..],
    })
}

/// Contents of the next element, which must have this tag.
fn take<'a>(b: &mut &'a [u8], tag: u8) -> Result<&'a [u8]> {
    let found = element(b, MAX_DEPTH)?;
    if found.tag != tag {
        return Err(Unreadable);
    }
    *b = found.rest;
    Ok(found.body)
}

/// Contents of an octet string, which can be written in pieces. Its tag may be
/// replaced by `[0]`.
fn octets(b: &[u8], depth: usize) -> Result<Vec<u8>> {
    let found = element(b, MAX_DEPTH)?;
    if found.tag & 0x20 == 0 {
        return Ok(found.body.to_vec());
    }
    let (mut out, mut rest) = (Vec::new(), found.body);
    while !rest.is_empty() {
        let next = element(rest, MAX_DEPTH)?;
        if depth == 0 || next.tag & !0x20 != OCTETS {
            return Err(Unreadable);
        }
        out.extend(octets(rest, depth - 1)?);
        rest = next.rest;
    }
    Ok(out)
}

fn number(b: &mut &[u8]) -> Result<u32> {
    let digits = take(b, INTEGER)?;
    if digits.is_empty() || digits.len() > 5 || digits[0] & 0x80 != 0 {
        return Err(Unreadable);
    }
    let value = digits.iter().fold(0u64, |n, d| (n << 8) | u64::from(*d));
    u32::try_from(value).map_err(|_| Unreadable)
}

// Object identifiers, without tag and length.
const PKCS7_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const PKCS7_ENCRYPTED: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06";
const PBES2: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d";
const PBKDF2: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c";
const PBMAC1: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0e";
/// Password-based encryption with SHA-1; the last byte names the cipher.
const PBE_SHA1: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01";
const BAG: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01";
const X509: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x16\x01";
const FRIENDLY_NAME: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x14";
const LOCAL_KEY_ID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x15";
/// Java marks the certificates it trusts with this.
const TRUSTED_KEY_USAGE: &[u8] = b"\x60\x86\x48\x01\x86\xf9\x66\xad\xca\x7b\x01\x01";
const DES_EDE3_CBC: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x03\x07";
const AES_CBC: [(&[u8], usize); 3] = [
    (b"\x60\x86\x48\x01\x65\x03\x04\x01\x02", 16),
    (b"\x60\x86\x48\x01\x65\x03\x04\x01\x16", 24),
    (b"\x60\x86\x48\x01\x65\x03\x04\x01\x2a", 32),
];

#[derive(Clone, Copy)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_digest(oid: &[u8]) -> Result<Self> {
        match oid {
            b"\x2b\x0e\x03\x02\x1a" => Ok(Self::Sha1),
            b"\x60\x86\x48\x01\x65\x03\x04\x02\x01" => Ok(Self::Sha256),
            b"\x60\x86\x48\x01\x65\x03\x04\x02\x02" => Ok(Self::Sha384),
            b"\x60\x86\x48\x01\x65\x03\x04\x02\x03" => Ok(Self::Sha512),
            _ => Err(Unsupported),
        }
    }

    fn from_hmac(oid: &[u8]) -> Result<Self> {
        match oid {
            b"\x2a\x86\x48\x86\xf7\x0d\x02\x07" => Ok(Self::Sha1),
            b"\x2a\x86\x48\x86\xf7\x0d\x02\x09" => Ok(Self::Sha256),
            b"\x2a\x86\x48\x86\xf7\x0d\x02\x0a" => Ok(Self::Sha384),
            b"\x2a\x86\x48\x86\xf7\x0d\x02\x0b" => Ok(Self::Sha512),
            _ => Err(Unsupported),
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    /// (output, block) sizes in bytes.
    fn sizes(self) -> (usize, usize) {
        match self {
            Self::Sha1 => (20, 64),
            Self::Sha256 => (32, 64),
            Self::Sha384 => (48, 128),
            Self::Sha512 => (64, 128),
        }
    }

    fn mac_matches(self, key: &[u8], data: &[u8], expected: &[u8]) -> bool {
        fn check<M: Mac + KeyInit>(key: &[u8], data: &[u8], expected: &[u8]) -> bool {
            <M as KeyInit>::new_from_slice(key)
                .is_ok_and(|mac| mac.chain_update(data).verify_slice(expected).is_ok())
        }
        match self {
            Self::Sha1 => check::<Hmac<Sha1>>(key, data, expected),
            Self::Sha256 => check::<Hmac<Sha256>>(key, data, expected),
            Self::Sha384 => check::<Hmac<Sha384>>(key, data, expected),
            Self::Sha512 => check::<Hmac<Sha512>>(key, data, expected),
        }
    }

    fn pbkdf2(self, password: &[u8], salt: &[u8], rounds: u32, size: usize) -> Zeroizing<Vec<u8>> {
        let mut key = Zeroizing::new(vec![0; size]);
        match self {
            Self::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, rounds, &mut key),
            Self::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, rounds, &mut key),
            Self::Sha384 => pbkdf2::pbkdf2_hmac::<Sha384>(password, salt, rounds, &mut key),
            Self::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, rounds, &mut key),
        }
        key
    }

    /// The key derivation of PKCS#12 itself (RFC 7292, B.2).
    fn pkcs12_kdf(
        self,
        password: Password<'_>,
        salt: &[u8],
        rounds: u32,
        purpose: u8,
        size: usize,
    ) -> Zeroizing<Vec<u8>> {
        let (_, block) = self.sizes();
        let fill = |out: &mut Vec<u8>, data: &[u8]| {
            let length = data.len().div_ceil(block) * block;
            out.extend(data.iter().cycle().take(length));
        };
        let mut input = Zeroizing::new(Vec::new());
        fill(&mut input, salt);
        fill(&mut input, &password.utf16());
        let mut key = Zeroizing::new(Vec::new());
        while key.len() < size {
            let mut hash = Zeroizing::new([&vec![purpose; block][..], &input[..]].concat());
            for _ in 0..rounds {
                hash = Zeroizing::new(self.digest(&hash));
            }
            key.extend_from_slice(&hash);
            // Each block of the input becomes itself plus the hash plus one.
            for chunk in input.chunks_mut(block) {
                let mut carry = 1u16;
                for (i, byte) in chunk.iter_mut().enumerate().rev() {
                    carry += u16::from(*byte) + u16::from(hash[i % hash.len()]);
                    *byte = carry as u8;
                    carry >>= 8;
                }
            }
        }
        key.truncate(size);
        key
    }
}

/// Salt and rounds, within what is reasonable.
fn salt_and_rounds<'a>(params: &mut &'a [u8]) -> Result<(&'a [u8], u32)> {
    let salt = take(params, OCTETS)?;
    let rounds = number(params)?;
    match rounds {
        1..=MAX_ITERATIONS => Ok((salt, rounds)),
        _ => Err(Unsupported),
    }
}

/// PBKDF2 settings: salt, rounds, an optional key length, then the hash.
fn pbkdf2_key(
    mut algorithm: &[u8],
    password: Password<'_>,
    size: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>> {
    if take(&mut algorithm, OID)? != PBKDF2 {
        return Err(Unsupported);
    }
    let mut params = take(&mut algorithm, SEQUENCE)?;
    let (salt, rounds) = salt_and_rounds(&mut params)?;
    let stated = if params.first() == Some(&INTEGER) {
        Some(number(&mut params)? as usize)
    } else {
        None
    };
    let hash = if params.is_empty() {
        Hash::Sha1
    } else {
        Hash::from_hmac(take(&mut take(&mut params, SEQUENCE)?, OID)?)?
    };
    let size = size.or(stated).filter(|s| (1..=64).contains(s));
    Ok(hash.pbkdf2(password.utf8(), salt, rounds, size.ok_or(Unreadable)?))
}

fn cbc<C>(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>>
where
    cbc::Decryptor<C>: KeyIvInit + BlockModeDecrypt,
    C: aes::cipher::BlockCipherDecrypt,
{
    let cipher = <cbc::Decryptor<C> as KeyIvInit>::new_from_slices(key, iv);
    cipher
        .map_err(|_| Unreadable)?
        .decrypt_padded_vec::<Pkcs7>(data)
        .map(Zeroizing::new)
        .map_err(|_| Unreadable)
}

fn decrypt(
    mut algorithm: &[u8],
    data: &[u8],
    password: Password<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    let oid = take(&mut algorithm, OID)?;
    if oid == PBES2 {
        let mut params = take(&mut algorithm, SEQUENCE)?;
        let kdf = take(&mut params, SEQUENCE)?;
        let mut cipher = take(&mut params, SEQUENCE)?;
        let name = take(&mut cipher, OID)?;
        let iv = take(&mut cipher, OCTETS)?;
        if name == DES_EDE3_CBC {
            return cbc::<des::TdesEde3>(&pbkdf2_key(kdf, password, Some(24))?, iv, data);
        }
        let size = AES_CBC.iter().find(|a| a.0 == name).ok_or(Unsupported)?.1;
        let key = pbkdf2_key(kdf, password, Some(size))?;
        return match size {
            16 => cbc::<aes::Aes128>(&key, iv, data),
            24 => cbc::<aes::Aes192>(&key, iv, data),
            _ => cbc::<aes::Aes256>(&key, iv, data),
        };
    }
    // 3DES with three or two keys, then RC2 with 128 or 40 bits.
    let (cipher, size) = match oid.strip_prefix(PBE_SHA1) {
        Some([cipher @ 3, ..]) => (*cipher, 24),
        Some([cipher @ (4 | 5), ..]) => (*cipher, 16),
        Some([cipher @ 6, ..]) => (*cipher, 5),
        _ => return Err(Unsupported),
    };
    let (salt, rounds) = salt_and_rounds(&mut take(&mut algorithm, SEQUENCE)?)?;
    let derive = |purpose, size| Hash::Sha1.pkcs12_kdf(password, salt, rounds, purpose, size);
    let (key, iv) = (derive(1, size), derive(2, 8));
    match cipher {
        3 => cbc::<des::TdesEde3>(&key, &iv, data),
        4 => cbc::<des::TdesEde2>(&key, &iv, data),
        _ => cbc::<rc2::Rc2>(&key, &iv, data),
    }
}

fn verify_integrity(mut mac_data: &[u8], safe: &[u8], password: Password<'_>) -> Result<()> {
    let mut info = take(&mut mac_data, SEQUENCE)?;
    let mut algorithm = take(&mut info, SEQUENCE)?;
    let expected = take(&mut info, OCTETS)?;
    let oid = take(&mut algorithm, OID)?;
    let (hash, key) = if oid == PBMAC1 {
        let mut params = take(&mut algorithm, SEQUENCE)?;
        let kdf = take(&mut params, SEQUENCE)?;
        let hash = Hash::from_hmac(take(&mut take(&mut params, SEQUENCE)?, OID)?)?;
        (hash, pbkdf2_key(kdf, password, None)?)
    } else {
        let hash = Hash::from_digest(oid)?;
        let salt = take(&mut mac_data, OCTETS)?;
        let rounds = if mac_data.is_empty() {
            1
        } else {
            number(&mut mac_data)?
        };
        if !(1..=MAX_ITERATIONS).contains(&rounds) {
            return Err(Unsupported);
        }
        (
            hash,
            hash.pkcs12_kdf(password, salt, rounds, 3, hash.sizes().0),
        )
    };
    hash.mac_matches(&key, safe, expected)
        .then_some(())
        .ok_or(Unreadable)
}

#[derive(Default)]
struct Labels {
    name: Option<String>,
    key_id: Option<Vec<u8>>,
    trusted: bool,
}

#[derive(Default)]
struct Bags {
    certificates: Vec<(Vec<u8>, Labels)>,
    /// Private keys, then secret keys, by their labels alone.
    private_keys: Vec<Labels>,
    secret_keys: Vec<Labels>,
}

fn labels(mut attributes: &[u8]) -> Result<Labels> {
    let mut out = Labels::default();
    while !attributes.is_empty() {
        let mut attribute = take(&mut attributes, SEQUENCE)?;
        let oid = take(&mut attribute, OID)?;
        let mut values = take(&mut attribute, SET)?;
        match oid {
            FRIENDLY_NAME => {
                let units: Vec<u16> = take(&mut values, BMP_STRING)?
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .collect();
                out.name = Some(String::from_utf16_lossy(&units));
            }
            LOCAL_KEY_ID => out.key_id = Some(take(&mut values, OCTETS)?.to_vec()),
            TRUSTED_KEY_USAGE => out.trusted = true,
            _ => {}
        }
    }
    Ok(out)
}

fn read_bags(mut contents: &[u8], out: &mut Bags, depth: usize) -> Result<()> {
    contents = take(&mut contents, SEQUENCE)?;
    while !contents.is_empty() {
        let mut bag = take(&mut contents, SEQUENCE)?;
        let kind = take(&mut bag, OID)?.strip_prefix(BAG);
        let mut value = take(&mut bag, CONTEXT_0)?;
        let labels = if bag.is_empty() {
            Labels::default()
        } else {
            labels(take(&mut bag, SET)?)?
        };
        match kind {
            // A key in plain text or encrypted. Its value is not looked at.
            Some([1 | 2]) => out.private_keys.push(labels),
            Some([3]) => {
                let mut certificate = take(&mut value, SEQUENCE)?;
                if take(&mut certificate, OID)? == X509 {
                    let der = octets(take(&mut certificate, CONTEXT_0)?, MAX_DEPTH)?;
                    out.certificates.push((der, labels));
                }
            }
            Some([5]) => out.secret_keys.push(labels),
            Some([6]) if depth > 0 => read_bags(value, out, depth - 1)?,
            _ => {}
        }
    }
    Ok(())
}

fn read(mut bytes: &[u8], password: Password<'_>) -> Result<Pkcs12Store> {
    let mut pfx = take(&mut bytes, SEQUENCE)?;
    number(&mut pfx)?;
    let mut info = take(&mut pfx, SEQUENCE)?;
    if take(&mut info, OID)? != PKCS7_DATA {
        // Signed with a certificate instead of protected with a password.
        return Err(Unsupported);
    }
    let safe = octets(take(&mut info, CONTEXT_0)?, MAX_DEPTH)?;
    let has_check = !pfx.is_empty();
    if has_check {
        verify_integrity(take(&mut pfx, SEQUENCE)?, &safe, password)?;
    }

    let mut bags = Bags::default();
    let mut parts = take(&mut &safe[..], SEQUENCE)?;
    while !parts.is_empty() {
        let mut part = take(&mut parts, SEQUENCE)?;
        let kind = take(&mut part, OID)?;
        let mut content = take(&mut part, CONTEXT_0)?;
        let plain = if kind == PKCS7_DATA {
            Zeroizing::new(octets(content, MAX_DEPTH)?)
        } else if kind == PKCS7_ENCRYPTED {
            let mut encrypted = take(&mut content, SEQUENCE)?;
            number(&mut encrypted)?;
            let mut info = take(&mut encrypted, SEQUENCE)?;
            take(&mut info, OID)?;
            let algorithm = take(&mut info, SEQUENCE)?;
            decrypt(algorithm, &octets(info, MAX_DEPTH)?, password)?
        } else {
            return Err(Unsupported);
        };
        read_bags(&plain, &mut bags, MAX_DEPTH)?;
    }
    Ok(Pkcs12Store {
        integrity_verified: has_check.then_some(true),
        entries: entries(&bags)?,
        certificates: bags.certificates.into_iter().map(|c| c.0).collect(),
    })
}

/// Join each key with its certificate by their shared ID, and that one with its
/// issuers. Certificates that Java trusts are entries of their own.
fn entries(bags: &Bags) -> Result<Vec<Pkcs12Entry>> {
    use x509_parser::prelude::*;
    let names: Vec<(String, String)> = bags
        .certificates
        .iter()
        .map(|(der, _)| match X509Certificate::from_der(der) {
            Ok((_, c)) => Ok((c.subject().to_string(), c.issuer().to_string())),
            Err(_) => Err(Unreadable),
        })
        .collect::<Result<_>>()?;
    let mut out: std::collections::BTreeMap<String, Pkcs12Entry> = Default::default();
    let mut add = |alias: String, entry_type, chain| {
        // Two entries can have one name.
        let mut unique = alias.clone();
        let mut count = 2;
        while out.contains_key(&unique) {
            unique = format!("{alias}#{count}");
            count += 1;
        }
        let entry = Pkcs12Entry {
            alias: unique.clone(),
            entry_type,
            chain,
        };
        out.insert(unique, entry);
    };
    let unnamed = |labels: &Labels| match &labels.key_id {
        Some(id) => hex::encode(id),
        None => "unnamed".to_string(),
    };
    for key in &bags.private_keys {
        let own = bags
            .certificates
            .iter()
            .position(|(_, l)| l.key_id.is_some() && l.key_id == key.key_id);
        let mut chain: Vec<usize> = own.into_iter().collect();
        while let Some((subject, issuer)) = chain.last().map(|last| &names[*last]) {
            let next = (0..names.len())
                .find(|i| names[*i].0 == *issuer && !bags.certificates[*i].1.trusted);
            match next {
                Some(i) if subject != issuer && !chain.contains(&i) => chain.push(i),
                _ => break,
            }
        }
        let alias = key.name.clone().unwrap_or_else(|| match own {
            Some(i) => names[i].0.clone(),
            None => unnamed(key),
        });
        add(alias, "private_key", chain);
    }
    for (i, (_, labels)) in bags.certificates.iter().enumerate() {
        if labels.trusted && labels.key_id.is_none() {
            let alias = labels.name.clone().unwrap_or_else(|| names[i].0.clone());
            add(alias, "trusted_certificate", vec![i]);
        }
    }
    for key in &bags.secret_keys {
        let alias = key.name.clone().unwrap_or_else(|| unnamed(key));
        add(alias, "secret_key", Vec::new());
    }
    Ok(out.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        std::fs::read(root.join(name)).unwrap()
    }

    fn password() -> String {
        String::from_utf8(fixture("keystores/password.txt"))
            .unwrap()
            .trim()
            .to_string()
    }

    fn listing(store: &Pkcs12Store) -> Vec<(&str, &str, usize)> {
        let entry = |e: &'_ Pkcs12Entry| (e.entry_type, e.chain.len());
        store
            .entries
            .iter()
            .map(|e| (e.alias.as_str(), entry(e).0, entry(e).1))
            .collect()
    }

    #[test]
    fn a_java_store_lists_what_keytool_lists() {
        let store = parse(&fixture("pkcs12/java.p12"), &password()).unwrap();
        assert_eq!(
            listing(&store),
            [
                ("aes-key", "secret_key", 0),
                ("root-ca", "trusted_certificate", 1),
                ("two", "private_key", 1)
            ]
        );
        assert_eq!(store.integrity_verified, Some(true));
    }

    #[test]
    fn certificates_without_an_entry_are_not_lost() {
        let store = parse(&fixture("pkcs12/certificates-only.p12"), &password()).unwrap();
        assert_eq!((store.certificates.len(), store.entries.len()), (1, 0));
    }

    #[test]
    fn old_and_new_protection_is_read() {
        for (file, alias, checked) in [
            ("pkcs12-legacy/rc2-40.p12", "legacy", Some(true)),
            ("pkcs12/pbmac1.p12", "pbmac1", Some(true)),
            ("pkcs12/unprotected.pfx", "unprotected", None),
        ] {
            let store = parse(&fixture(file), &password()).unwrap();
            assert_eq!(listing(&store), [(alias, "private_key", 1)], "{file}");
            assert_eq!(store.integrity_verified, checked, "{file}");
        }
    }

    #[test]
    fn a_wrong_password_is_an_error() {
        for file in ["pkcs12/bundle.p12", "pkcs12/pbmac1.p12", "pkcs12/java.p12"] {
            for wrong in ["", "wrong"] {
                let result = parse(&fixture(file), wrong);
                assert_eq!(result.err(), Some(Unreadable), "{file}");
            }
        }
    }

    /// RFC 7292 has no test vectors; these are from the OpenSSL test suite.
    #[test]
    fn key_derivation_matches_openssl() {
        let salt = hex::decode("0A58CF64530D823F").unwrap();
        let key = Hash::Sha1.pkcs12_kdf(Password::Text("smeg"), &salt, 1, 1, 24);
        assert_eq!(
            hex::encode_upper(&*key),
            "8AAAE6297B6CB04642AB5B077851284EB7128F1A2A7FBCA3"
        );
        let iv = Hash::Sha1.pkcs12_kdf(Password::Text("smeg"), &salt, 1, 2, 8);
        assert_eq!(hex::encode_upper(&*iv), "79993DFE048D3B76");
    }

    #[test]
    fn damaged_stores_are_errors_and_never_a_crash() {
        for file in ["pkcs12/unprotected.pfx", "pkcs12-legacy/rc2-40.p12"] {
            let whole = fixture(file);
            for end in 0..whole.len() {
                assert!(parse(&whole[..end], &password()).is_err(), "{file} {end}");
            }
            for at in 0..whole.len() {
                for value in [0x00, 0x01, 0x30, 0x80, 0x84, 0xff] {
                    let mut damaged = whole.clone();
                    damaged[at] = value;
                    let _ = parse(&damaged, &password());
                }
            }
        }
        // Deeply nested pieces must not use up the stack.
        let _ = parse(&[0x30, 0x80].repeat(100_000), "");
    }
}
