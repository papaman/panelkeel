//! Reads, checks and makes certificates and keys. Touches nothing outside memory.
//!
//! Apache stops when it is given a certificate that it cannot use, so
//! everything doubtful is refused here. No error text repeats the input,
//! because people paste keys into the wrong field.

use panelkeel_proto::ssl::{CertificateInfo, KeyKind, PublicKey, Subject};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PublicKeyData};
use rustls_pki_types::PrivateKeyDer;
use sha2::{Digest, Sha256};
use x509_parser::prelude::{
    FromDer, GeneralName, ParsedExtension, X509Certificate, X509CertificationRequest, X509Name,
};
use x509_parser::public_key::PublicKey as Parsed;
use x509_parser::x509::SubjectPublicKeyInfo;

const MAX_TEXT: usize = 128 * 1024;
const MAX_CHAIN: usize = 10;
/// Self-signed certificates protect nothing that an expiry date would help with.
const SELF_SIGNED_DAYS: i64 = 3650;

type Checked<T> = Result<T, String>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn blocks(text: &str) -> Checked<Vec<pem::Pem>> {
    if text.len() > MAX_TEXT {
        return Err("The certificate or key text is too long.".into());
    }
    pem::parse_many(text).map_err(|_| "The text is not in PEM format.".into())
}

/// The certificates in a PEM text, as DER.
pub fn split(text: &str) -> Checked<Vec<Vec<u8>>> {
    let blocks = blocks(text)?;
    if blocks.iter().any(|b| b.tag() != "CERTIFICATE") {
        return Err("The certificate text contains something other than certificates.".into());
    }
    Ok(blocks.into_iter().map(pem::Pem::into_contents).collect())
}

pub fn join(certificates: &[Vec<u8>]) -> String {
    certificates.iter().map(|der| encode("CERTIFICATE", der.clone())).collect()
}

fn encode(tag: &str, der: Vec<u8>) -> String {
    pem::encode_config(&pem::Pem::new(tag, der), pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF))
}

fn parse(der: &[u8]) -> Checked<X509Certificate<'_>> {
    match X509Certificate::from_der(der) {
        Ok(([], c)) => Ok(c),
        _ => Err("The certificate is damaged.".into()),
    }
}

fn public_key(spki: &SubjectPublicKeyInfo) -> Checked<PublicKey> {
    let unsupported = || "Only RSA keys of 2048 to 8192 bits and ECDSA keys P-256 and P-384 are supported.".to_owned();
    match spki.parsed().map_err(|_| unsupported())? {
        Parsed::RSA(k) => {
            let strip = |b: &[u8]| b.iter().copied().skip_while(|b| *b == 0).collect::<Vec<u8>>();
            let (modulus, exponent) = (strip(k.modulus), strip(k.exponent));
            let bits = modulus.first().map_or(0, |b| modulus.len() as u32 * 8 - b.leading_zeros());
            if !(2048..=8192).contains(&bits) {
                return Err(unsupported());
            }
            Ok(PublicKey::Rsa { modulus: hex(&modulus), exponent: hex(&exponent), bits })
        }
        Parsed::EC(point) => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string());
            let (curve, size) = match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => ("prime256v1", 32),
                Some("1.3.132.0.34") => ("secp384r1", 48),
                _ => return Err(unsupported()),
            };
            let data = point.data();
            let point = match data.first() {
                Some(4) if data.len() == 2 * size + 1 => {
                    let sign = 2 + (data[2 * size] & 1);
                    [&[sign], &data[1..=size]].concat()
                }
                Some(2 | 3) if data.len() == size + 1 => data.to_vec(),
                _ => return Err(unsupported()),
            };
            Ok(PublicKey::Ec { curve: curve.into(), point: hex(&point) })
        }
        _ => Err(unsupported()),
    }
}

/// The same key always has the same identifier, so equal identifiers mean a match.
pub fn key_id(key: &PublicKey) -> String {
    let text = match key {
        PublicKey::Rsa { modulus, exponent, .. } => format!("rsa {modulus} {exponent}"),
        PublicKey::Ec { curve, point } => format!("ec {curve} {point}"),
    };
    let h = hex(&Sha256::digest(text));
    format!("{}_{}_{}", &h[..5], &h[5..10], &h[10..42])
}

/// `example_com_12345_12345_...`, like the published examples. How they are computed is undocumented.
pub fn item_id(domain: &str, key: &PublicKey, middle: Option<i64>, der: &[u8]) -> String {
    let name: String = domain.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(100).collect();
    let middle = middle.map(|m| format!("{m}_")).unwrap_or_default();
    format!("{name}_{}_{middle}{}", &key_id(key)[..11], &hex(&Sha256::digest(der))[..32])
}

/// The SHA-256 of a certificate's public key, in Base64: how one server knows another
/// one again, also after its certificate was renewed with the same key.
pub fn fingerprint(text: &str) -> Checked<String> {
    let all = split(text)?;
    let first = parse(all.first().ok_or("There is no certificate.")?)?;
    Ok(crate::zone::base64(&Sha256::digest(first.public_key().raw)))
}

pub struct PrivateKey {
    pair: KeyPair,
    pub public: PublicKey,
    /// Encoded again, so that nothing else from the input reaches the disk.
    pub text: String,
}

impl PrivateKey {
    /// The public half as it is published in a DKIM record, before Base64.
    pub fn public_der(&self) -> Vec<u8> {
        self.pair.subject_public_key_info()
    }
}

pub fn read_key(text: &str) -> Checked<PrivateKey> {
    let bad = || {
        "The private key is damaged or of an unsupported kind. RSA with at least 2048 bits, ECDSA P-256 and P-384 are supported.".to_owned()
    };
    let mut blocks = blocks(text)?;
    // OpenSSL writes this block in front of some ECDSA keys.
    blocks.retain(|b| b.tag() != "EC PARAMETERS");
    let [block] = &blocks[..] else { return Err("Give exactly one private key.".into()) };
    if block.tag() == "ENCRYPTED PRIVATE KEY" || block.headers().iter().next().is_some() {
        return Err("The private key is protected by a passphrase. Remove the passphrase first.".into());
    }
    let der = PrivateKeyDer::try_from(block.contents()).map_err(|_| bad())?;
    let tag = match der {
        PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
        PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
        PrivateKeyDer::Pkcs8(_) => "PRIVATE KEY",
        _ => return Err(bad()),
    };
    let pair = KeyPair::try_from(&der).map_err(|_| bad())?;
    finish_key(pair, tag)
}

fn finish_key(pair: KeyPair, tag: &str) -> Checked<PrivateKey> {
    let spki = pair.subject_public_key_info();
    let (_, parsed) =
        SubjectPublicKeyInfo::from_der(&spki).map_err(|_| "The private key is of an unsupported kind.".to_owned())?;
    let public = public_key(&parsed)?;
    let text = encode(tag, pair.serialize_der());
    Ok(PrivateKey { public, text, pair })
}

pub fn generate_key(kind: KeyKind) -> Checked<PrivateKey> {
    let pair = match kind {
        KeyKind::Rsa2048 => KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048),
        KeyKind::Rsa4096 => KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_4096),
        KeyKind::P256 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256),
        KeyKind::P384 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384),
    };
    finish_key(pair.map_err(|_| "The key could not be generated.".to_owned())?, "PRIVATE KEY")
}

fn params(subject: &Subject) -> Checked<CertificateParams> {
    let mut p =
        CertificateParams::new(subject.domains.clone()).map_err(|_| "A domain name is not valid.".to_owned())?;
    let mut name = DistinguishedName::new();
    // A common name longer than 64 characters is not allowed; the names are listed separately anyway.
    if let Some(d) = subject.domains.first().filter(|d| d.len() <= 64) {
        name.push(DnType::CommonName, d.as_str());
    }
    if !subject.country.is_empty() {
        let country = rcgen::string::PrintableString::try_from(subject.country.as_str())
            .map_err(|_| "The country code is not valid.".to_owned())?;
        name.push(DnType::CountryName, rcgen::DnValue::PrintableString(country));
    }
    let parts = [
        (DnType::StateOrProvinceName, &subject.state),
        (DnType::LocalityName, &subject.locality),
        (DnType::OrganizationName, &subject.organization),
        (DnType::OrganizationalUnitName, &subject.unit),
    ];
    for (kind, value) in parts.into_iter().filter(|(_, v)| !v.is_empty()) {
        name.push(kind, value.as_str());
    }
    if !subject.email.is_empty() {
        let email = rcgen::string::Ia5String::try_from(subject.email.as_str())
            .map_err(|_| "The email address is not valid.".to_owned())?;
        name.push(DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]), rcgen::DnValue::Ia5String(email));
    }
    p.distinguished_name = name;
    Ok(p)
}

/// A certificate signing request, as DER.
pub fn request(subject: &Subject, key: &PrivateKey) -> Checked<Vec<u8>> {
    let made = params(subject)?.serialize_request(&key.pair);
    made.map(|r| r.der().to_vec()).map_err(|_| "The request could not be made.".into())
}

pub fn request_text(der: &[u8]) -> String {
    encode("CERTIFICATE REQUEST", der.to_vec())
}

pub fn self_signed(subject: &Subject, key: &PrivateKey) -> Checked<Vec<u8>> {
    let mut p = params(subject)?;
    let now = time::OffsetDateTime::now_utc();
    // A day early, for visitors whose clock is behind.
    p.not_before = now - time::Duration::days(1);
    p.not_after = now + time::Duration::days(SELF_SIGNED_DAYS);
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let made = p.self_signed(&key.pair);
    made.map(|c| c.der().to_vec()).map_err(|_| "The certificate could not be made.".into())
}

fn names(name: &X509Name) -> Vec<(String, String)> {
    let long = |oid: String| match oid.as_str() {
        "2.5.4.3" => "commonName".to_owned(),
        "2.5.4.6" => "countryName".to_owned(),
        "2.5.4.7" => "localityName".to_owned(),
        "2.5.4.8" => "stateOrProvinceName".to_owned(),
        "2.5.4.10" => "organizationName".to_owned(),
        "2.5.4.11" => "organizationalUnitName".to_owned(),
        "1.2.840.113549.1.9.1" => "emailAddress".to_owned(),
        _ => oid,
    };
    name.iter_attributes()
        .map(|a| {
            let value: String = a.as_str().unwrap_or_default().chars().filter(|c| !c.is_control()).collect();
            (long(a.attr_type().to_id_string()), value)
        })
        .collect()
}

fn signature_name(c: &X509Certificate) -> Option<&'static str> {
    Some(match c.signature_algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        _ => return None,
    })
}

fn validation(c: &X509Certificate) -> Option<String> {
    c.extensions().iter().find_map(|e| match e.parsed_extension() {
        ParsedExtension::CertificatePolicies(all) => {
            all.iter().find_map(|p| match p.policy_id.to_id_string().as_str() {
                "2.23.140.1.1" => Some("ev".to_owned()),
                "2.23.140.1.2.1" => Some("dv".to_owned()),
                "2.23.140.1.2.2" => Some("ov".to_owned()),
                _ => None,
            })
        }
        _ => None,
    })
}

/// The names that a certificate is for, in lowercase. The common name counts
/// only when there is no list of names.
fn domains(c: &X509Certificate) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    if let Ok(Some(list)) = c.subject_alternative_name() {
        for name in &list.value.general_names {
            if let GeneralName::DNSName(d) = name {
                found.push(d.to_ascii_lowercase());
            }
        }
    } else if let Some(cn) = c.subject().iter_common_name().next().and_then(|a| a.as_str().ok()) {
        found.push(cn.to_ascii_lowercase());
    }
    // These are shown to people, so nothing that is not a name may pass.
    found.retain(|d| crate::validate::domain(d.strip_prefix("*.").unwrap_or(d)).is_ok());
    found.dedup();
    found
}

/// Whether a certificate with this name is valid for a domain. A wildcard covers one label.
pub fn covers(name: &str, domain: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(rest) => domain.split_once('.').is_some_and(|(_, d)| d == rest),
        None => name == domain,
    }
}

/// Reads a certificate and refuses kinds that no browser or web server would accept.
/// The caller fills in who owns it.
pub fn describe(der: &[u8]) -> Checked<CertificateInfo> {
    let info = describe_any(der)?;
    if info.domains.is_empty() { Err("The certificate names no domain.".into()) } else { Ok(info) }
}

/// The same for a certificate that a service already uses, whose name may be no domain.
pub(crate) fn describe_any(der: &[u8]) -> Checked<CertificateInfo> {
    let c = parse(der)?;
    let key = public_key(c.public_key())?;
    let signature = signature_name(&c).ok_or("The certificate is signed with an outdated or unsupported method.")?;
    let domains = domains(&c);
    let first = domains.first().cloned().unwrap_or_default();
    let self_signed = c.subject().as_raw() == c.issuer().as_raw() && c.verify_signature(None).is_ok();
    let not_after = c.validity().not_after.timestamp();
    Ok(CertificateInfo {
        user: String::new(),
        id: item_id(&first, &key, Some(not_after), der),
        name: first,
        created: 0,
        not_before: c.validity().not_before.timestamp(),
        not_after,
        self_signed,
        serial: hex(c.raw_serial()),
        subject: names(c.subject()),
        issuer: names(c.issuer()),
        signature_algorithm: signature.into(),
        validation: if self_signed { None } else { validation(&c) },
        domains,
        key,
        installed: false,
        automatic: false,
    })
}

/// Whether the certificate can serve a website now.
pub fn usable(der: &[u8], now: i64) -> Checked<()> {
    let c = parse(der)?;
    if c.validity().not_after.timestamp() <= now {
        return Err("The certificate has expired.".into());
    }
    if c.validity().not_before.timestamp() > now {
        return Err("The certificate is not valid yet.".into());
    }
    match c.extended_key_usage() {
        Ok(None) => Ok(()),
        Ok(Some(u)) if u.value.any || u.value.server_auth => Ok(()),
        _ => Err("The certificate is not meant for websites.".into()),
    }
}

/// Which of these certificates lead from one to its authority, in this order.
fn climb(leaf: &X509Certificate, known: &[X509Certificate], now: i64) -> Vec<usize> {
    let mut current = leaf;
    let mut used: Vec<usize> = Vec::new();
    while used.len() < MAX_CHAIN && current.subject().as_raw() != current.issuer().as_raw() {
        let next = known.iter().enumerate().find(|(i, c)| {
            !used.contains(i)
                && c.subject().as_raw() == current.issuer().as_raw()
                && c.is_ca()
                && c.validity().not_after.timestamp() > now
                // Nobody relies on the signature that an authority gives itself.
                && (signature_name(c).is_some() || c.subject().as_raw() == c.issuer().as_raw())
                && current.verify_signature(Some(c.public_key())).is_ok()
        });
        let Some((i, c)) = next else { break };
        used.push(i);
        current = c;
    }
    used
}

/// The chain of a certificate, and the name of its issuer, from everything that the server knows.
pub fn known_chain(leaf: &[u8], known: &[Vec<u8>], now: i64) -> Checked<(String, Vec<Vec<u8>>)> {
    let first = parse(leaf)?;
    let (texts, parsed): (Vec<&Vec<u8>>, Vec<_>) = known.iter().filter_map(|der| Some((der, parse(der).ok()?))).unzip();
    let mut used = climb(&first, &parsed, now);
    used.retain(|i| parsed[*i].subject().as_raw() != parsed[*i].issuer().as_raw());
    let issuer = names(first.issuer());
    let wanted = ["commonName", "organizationName"];
    let name = wanted.iter().find_map(|w| issuer.iter().find(|(k, _)| k == w)).map(|(_, v)| v.clone());
    Ok((name.unwrap_or_default(), used.into_iter().map(|i| texts[i].clone()).collect()))
}

/// Why browsers refuse a certificate with this chain, as OpenSSL calls it.
pub fn problem(leaf: &[u8], chain: &[Vec<u8>], authorities: &[Vec<u8>], now: i64) -> Option<&'static str> {
    let Ok(first) = parse(leaf) else { return Some("CERT_UNTRUSTED") };
    let trusted = |c: &X509Certificate, der: &[u8]| {
        authorities.iter().filter(|a| *a == der || parse(a).is_ok_and(|a| climb(c, &[a], now).len() == 1)).count() > 0
    };
    if first.subject().as_raw() == first.issuer().as_raw() && !trusted(&first, leaf) {
        return Some("DEPTH_ZERO_SELF_SIGNED_CERT");
    }
    let parsed: Vec<_> = chain.iter().filter_map(|der| Some((der, parse(der).ok()?))).collect();
    let (texts, parsed): (Vec<_>, Vec<_>) = parsed.into_iter().unzip();
    let top = climb(&first, &parsed, now).last().copied();
    if !top.map_or_else(|| trusted(&first, leaf), |i| trusted(&parsed[i], texts[i])) {
        return Some("UNABLE_TO_GET_ISSUER_CERT_LOCALLY");
    }
    if first.validity().not_after.timestamp() <= now {
        return Some("CERT_HAS_EXPIRED");
    }
    (first.validity().not_before.timestamp() > now).then_some("CERT_NOT_YET_VALID")
}

/// The parts of a subject, such as `("commonName", …)`.
pub type Names = Vec<(String, String)>;

/// Who a signing request is for: its subject, then all its domains.
pub fn read_request(text: &str) -> Checked<(Names, Vec<String>)> {
    let bad = || "The signing request is damaged.".to_owned();
    let blocks = blocks(text)?;
    let [block] = &blocks[..] else { return Err(bad()) };
    let (_, request) = X509CertificationRequest::from_der(block.contents()).map_err(|_| bad())?;
    let subject = names(&request.certification_request_info.subject);
    let mut domains: Vec<String> = Vec::new();
    for e in request.requested_extensions().into_iter().flatten() {
        if let ParsedExtension::SubjectAlternativeName(list) = e {
            domains.extend(list.general_names.iter().filter_map(|n| match n {
                GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
                _ => None,
            }));
        }
    }
    if domains.is_empty() {
        domains.extend(subject.iter().filter(|(k, _)| k == "commonName").map(|(_, v)| v.clone()));
    }
    Ok((subject, domains))
}

/// Orders the certificates between this one and its authority, and drops the
/// rest: bundles often hold certificates that do not belong to the chain.
/// Refuses a bundle that does not lead to the certificate's issuer.
pub fn chain(leaf: &[u8], bundle: &[Vec<u8>], now: i64) -> Checked<Vec<Vec<u8>>> {
    if bundle.len() > MAX_CHAIN {
        return Err("The chain has too many certificates.".into());
    }
    let parsed = bundle.iter().map(|der| parse(der)).collect::<Checked<Vec<_>>>()?;
    let mut used = climb(&parse(leaf)?, &parsed, now);
    let is_leaf = |der: &Vec<u8>| der == leaf;
    if used.is_empty() && !bundle.iter().all(is_leaf) {
        return Err("The chain does not contain a valid certificate of this certificate's issuer.".into());
    }
    // Clients have the self-signed certificate of an authority already, or do not trust it.
    used.retain(|i| parsed[*i].subject().as_raw() != parsed[*i].issuer().as_raw());
    Ok(used.into_iter().map(|i| bundle[i].clone()).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rcgen::{BasicConstraints, IsCa, Issuer};

    /// A certificate authority for tests.
    pub struct Authority {
        params: CertificateParams,
        key: KeyPair,
        pub der: Vec<u8>,
    }

    impl Authority {
        pub fn new(name: &str, parent: Option<&Authority>) -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::default();
            params.distinguished_name = DistinguishedName::new();
            params.distinguished_name.push(DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let made = match parent {
                Some(p) => params.signed_by(&key, &Issuer::from_params(&p.params, &p.key)),
                None => params.self_signed(&key),
            };
            Self { der: made.unwrap().der().to_vec(), params, key }
        }

        /// `days` counts from now to the end, and may be negative.
        pub fn issue(&self, names: &[&str], key: &PrivateKey, days: i64) -> Vec<u8> {
            let mut p = params(&subject(names)).unwrap();
            let now = time::OffsetDateTime::now_utc();
            (p.not_before, p.not_after) = (now - time::Duration::days(60), now + time::Duration::days(days));
            p.signed_by(&key.pair, &Issuer::from_params(&self.params, &self.key)).unwrap().der().to_vec()
        }
    }

    pub fn subject(names: &[&str]) -> Subject {
        Subject { domains: names.iter().map(|n| n.to_string()).collect(), ..Subject::default() }
    }

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    #[test]
    fn a_fingerprint_is_that_of_the_key() {
        let key = KeyPair::generate().unwrap();
        let made = |name: &str, key: &KeyPair| {
            CertificateParams::new([name.to_owned()]).unwrap().self_signed(key).unwrap().pem()
        };
        let first = fingerprint(&made("a.example", &key)).unwrap();
        assert_eq!(first, crate::zone::base64(&Sha256::digest(key.subject_public_key_info())));
        assert_eq!(first, fingerprint(&made("renewed.example", &key)).unwrap());
        assert_ne!(first, fingerprint(&made("a.example", &KeyPair::generate().unwrap())).unwrap());
        assert!(fingerprint("nothing").is_err());
    }

    #[test]
    fn keys_of_every_kind_survive_reading() {
        for (kind, length) in [(KeyKind::Rsa2048, Some(2048)), (KeyKind::P256, None), (KeyKind::P384, None)] {
            let made = generate_key(kind).unwrap();
            let read = read_key(&format!("\r\n{}  \n", made.text.replace('\n', "\r\n"))).unwrap();
            assert_eq!(made.public, read.public);
            assert_eq!(made.text, read.text);
            if let PublicKey::Rsa { bits, exponent, .. } = &read.public {
                assert_eq!((Some(*bits), exponent.as_str()), (length, "010001"));
            }
            let c = describe(&self_signed(&subject(&["a.example"]), &made).unwrap()).unwrap();
            assert!(c.self_signed && c.key == made.public && key_id(&c.key) == key_id(&read.public));
        }
    }

    #[test]
    fn unsuitable_keys_are_refused_without_showing_them() {
        let other = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap().serialize_pem();
        let good = generate_key(KeyKind::P256).unwrap().text;
        let cut = good.replacen("MIG", "MIH", 1);
        let locked = good.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        for bad in ["", "SECRET", &other, &cut, &locked, &format!("{good}{good}")] {
            let e = read_key(bad).err().unwrap_or_else(|| panic!("{bad}"));
            assert!(!e.contains("SECRET") && !e.contains("MI"), "{e}");
        }
        assert!(split(&good).is_err(), "a key is not a certificate");
    }

    #[test]
    fn names_are_matched_like_browsers_do() {
        assert!(covers("a.example", "a.example"));
        assert!(covers("*.a.example", "www.a.example"));
        for (name, domain) in
            [("*.a.example", "a.example"), ("*.a.example", "x.y.a.example"), ("a.example", "b.example")]
        {
            assert!(!covers(name, domain), "{name} {domain}");
        }
    }

    #[test]
    fn dates_are_checked() {
        let (ca, key) = (Authority::new("Root", None), generate_key(KeyKind::P256).unwrap());
        assert!(usable(&ca.issue(&["a.example"], &key, 10), now()).is_ok());
        assert!(usable(&ca.issue(&["a.example"], &key, -1), now()).unwrap_err().contains("expired"));
        assert!(usable(&ca.issue(&["a.example"], &key, 10), now() - 90 * 86400).unwrap_err().contains("yet"));
    }

    #[test]
    fn chains_are_ordered_and_checked() {
        let root = Authority::new("Root", None);
        let upper = Authority::new("Upper", Some(&root));
        let lower = Authority::new("Lower", Some(&upper));
        // The same name as the real issuer, but another key.
        let fake = Authority::new("Lower", None);
        let key = generate_key(KeyKind::P256).unwrap();
        let leaf = lower.issue(&["a.example"], &key, 10);
        let all = [root.der.clone(), upper.der.clone(), fake.der.clone(), lower.der.clone()];
        assert_eq!(chain(&leaf, &all, now()).unwrap(), [lower.der.clone(), upper.der.clone()]);
        assert_eq!(chain(&leaf, &[], now()).unwrap().len(), 0);
        assert!(chain(&leaf, &[fake.der], now()).is_err());
        assert!(chain(&leaf, &[upper.der], now()).is_err());
        // A website's certificate cannot act as an authority.
        let own = self_signed(&subject(&["a.example"]), &key).unwrap();
        assert!(chain(&leaf, &[own], now()).is_err());
    }

    #[test]
    fn what_browsers_refuse_has_a_name() {
        let root = Authority::new("Root", None);
        let lower = Authority::new("Lower", Some(&root));
        let key = generate_key(KeyKind::P256).unwrap();
        let trusted = [Authority::new("Other", None).der, root.der.clone()];
        let (leaf, chain) = (lower.issue(&["a.example"], &key, 10), [lower.der.clone()]);
        assert_eq!(problem(&leaf, &chain, &trusted, now()), None);
        assert_eq!(problem(&root.issue(&["a.example"], &key, 10), &[], &trusted, now()), None);
        assert_eq!(problem(&leaf, &[], &trusted, now()), Some("UNABLE_TO_GET_ISSUER_CERT_LOCALLY"));
        assert_eq!(problem(&leaf, &chain, &trusted[..1], now()), Some("UNABLE_TO_GET_ISSUER_CERT_LOCALLY"));
        let old = lower.issue(&["a.example"], &key, -1);
        assert_eq!(problem(&old, &chain, &trusted, now()), Some("CERT_HAS_EXPIRED"));
        let own = self_signed(&subject(&["a.example"]), &key).unwrap();
        assert_eq!(problem(&own, &[], &trusted, now()), Some("DEPTH_ZERO_SELF_SIGNED_CERT"));

        let known = [trusted.to_vec(), chain.to_vec()].concat();
        assert_eq!(known_chain(&leaf, &known, now()).unwrap(), ("Lower".into(), chain.to_vec()));
        assert_eq!(known_chain(&own, &known, now()).unwrap().1.len(), 0);
    }

    #[test]
    fn requests_can_be_read_again() {
        let key = generate_key(KeyKind::P256).unwrap();
        let text = request_text(&request(&subject(&["a.example", "www.a.example"]), &key).unwrap());
        let (names, domains) = read_request(&text).unwrap();
        assert_eq!(names, [("commonName".to_owned(), "a.example".to_owned())]);
        assert_eq!(domains, ["a.example", "www.a.example"]);
        assert!(read_request(&key.text).is_err());
    }

    #[test]
    fn requests_carry_the_subject() {
        let key = generate_key(KeyKind::P256).unwrap();
        let s = Subject { country: "GR".into(), email: "a@a.example".into(), ..subject(&["a.example", "*.a.example"]) };
        let der = request(&s, &key).unwrap();
        let (_, r) = X509CertificationRequest::from_der(&der).unwrap();
        r.verify_signature().unwrap();
        let names = names(&r.certification_request_info.subject);
        assert!(names.contains(&("emailAddress".into(), "a@a.example".into())), "{names:?}");
        assert!(request(&Subject { country: "ü".into(), ..s }, &key).is_err());
    }
}
