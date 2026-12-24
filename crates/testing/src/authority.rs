//! Certificates that an authority signed, for tests of what is refused without one.

use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair};

pub struct Issued {
    pub certificate: String,
    pub key: String,
    /// Between the certificate and the root.
    pub chain: String,
    /// The root and the certificate below it in binary form, as a system trusts them.
    pub trusted: Vec<Vec<u8>>,
}

fn named(name: &str, domains: &[&str]) -> CertificateParams {
    let mut p = CertificateParams::new(domains.iter().map(|d| d.to_string()).collect::<Vec<_>>()).unwrap();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    if domains.is_empty() {
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    p
}

/// A new authority for each call.
pub fn issued(domains: &[&str]) -> Issued {
    let [root_key, middle_key, key] = [(); 3].map(|()| KeyPair::generate().unwrap());
    let (root, middle) = (named("Test Root", &[]), named("Test Authority", &[]));
    let above = root.self_signed(&root_key).unwrap();
    let chain = middle.signed_by(&middle_key, &Issuer::from_params(&root, &root_key)).unwrap();
    let mut leaf = named(domains[0], domains);
    leaf.not_after = rcgen::date_time_ymd(2090, 1, 1);
    let leaf = leaf.signed_by(&key, &Issuer::from_params(&middle, &middle_key)).unwrap();
    let trusted = vec![above.der().to_vec(), chain.der().to_vec()];
    Issued { certificate: leaf.pem(), key: key.serialize_pem(), chain: chain.pem(), trusted }
}
