//! Checks the signed statement of a provider about who somebody is: an ID
//! token, as OpenID Connect Core 1.0 and RFC 7519 describe it.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

/// Clocks differ.
const TOLERANCE: i64 = 60;
const OLDEST: i64 = 15 * 60;
const LONGEST_TOKEN: usize = 32 * 1024;
const MOST_KEYS: usize = 50;

#[derive(Debug, Clone, Deserialize)]
struct Key {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "use")]
    usage: Option<String>,
    #[serde(default)]
    crv: String,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
    #[serde(default)]
    x: String,
    #[serde(default)]
    y: String,
}

/// The keys that a provider signs with.
#[derive(Debug, Default)]
pub struct Keys(Vec<Key>);

impl Keys {
    pub fn read(text: &str) -> Option<Self> {
        #[derive(Deserialize)]
        struct All {
            keys: Vec<serde_json::Value>,
        }
        let all: All = serde_json::from_str(text).ok()?;
        // One of a kind that we do not know must not hide the others.
        Some(Self(all.keys.into_iter().take(MOST_KEYS).filter_map(|k| serde_json::from_value(k).ok()).collect()))
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    #[serde(default)]
    azp: Option<String>,
    // Some providers send these with a fraction.
    exp: f64,
    iat: f64,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    /// The only thing that never changes and never goes to somebody else, together with the provider.
    pub subject: String,
    /// For people to read. Never used to find an account.
    pub name: String,
}

pub struct Wanted<'a> {
    pub issuer: &'a str,
    pub client: &'a str,
    pub nonce: &'a str,
    pub now: i64,
}

#[derive(Debug, PartialEq)]
pub enum Problem {
    /// The provider may have a new key.
    UnknownKey,
    Wrong(&'static str),
}

fn wrong<T>(why: &'static str) -> Result<T, Problem> {
    Err(Problem::Wrong(why))
}

fn decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()
}

/// Neither `none` nor the kinds that are signed with the client's secret.
fn signed_by(key: &Key, alg: &str, message: &[u8], signature: &[u8]) -> bool {
    match alg {
        "RS256" if key.kty == "RSA" => {
            let (Some(n), Some(e)) = (decode(&key.n), decode(&key.e)) else { return false };
            RsaPublicKeyComponents { n, e }.verify(&RSA_PKCS1_2048_8192_SHA256, message, signature).is_ok()
        }
        "ES256" if key.kty == "EC" && key.crv == "P-256" => {
            let (Some(x), Some(y)) = (decode(&key.x), decode(&key.y)) else { return false };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            // The uncompressed form of a point.
            let point = [&[4], &x[..], &y[..]].concat();
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).verify(message, signature).is_ok()
        }
        _ => false,
    }
}

/// Without line breaks, and short enough for a table.
pub fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect::<String>().trim().to_owned()
}

pub fn is_subject(text: &str) -> bool {
    // The limit is the standard's.
    (1..=255).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

pub fn check(token: &str, keys: &Keys, wanted: &Wanted) -> Result<Identity, Problem> {
    if token.len() > LONGEST_TOKEN {
        return wrong("it is too long");
    }
    let mut parts = token.split('.');
    let (Some(head), Some(body), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return wrong("it does not have three parts");
    };
    let header = decode(head).and_then(|h| serde_json::from_slice::<Header>(&h).ok());
    let (Some(header), Some(signature)) = (header, decode(signature)) else { return wrong("it cannot be read") };
    if !["RS256", "ES256"].contains(&header.alg.as_str()) || header.crit.is_some() {
        return wrong("its kind of signature is not supported");
    }
    let for_signing = |k: &&Key| k.usage.as_deref().is_none_or(|u| u == "sig");
    let named = |k: &&Key| header.kid.is_none() || k.kid == header.kid;
    let mut fitting = keys.0.iter().filter(for_signing).filter(named).peekable();
    if fitting.peek().is_none() {
        return Err(Problem::UnknownKey);
    }
    let message = &token[..head.len() + 1 + body.len()];
    if !fitting.any(|k| signed_by(k, &header.alg, message.as_bytes(), &signature)) {
        return wrong("its signature is not the provider's");
    }
    let Some(claims) = decode(body).and_then(|b| serde_json::from_slice::<Claims>(&b).ok()) else {
        return wrong("something in it is missing");
    };
    if claims.iss != wanted.issuer {
        return wrong("it is from another provider");
    }
    let (for_us, alone) = match &claims.aud {
        Audience::One(one) => (one == wanted.client, true),
        Audience::Many(all) => (all.iter().any(|a| a == wanted.client), all.len() == 1),
    };
    let azp = claims.azp.as_deref();
    if !for_us || azp.is_some_and(|a| a != wanted.client) || !alone && azp.is_none() {
        return wrong("it is for another client");
    }
    // Numbers that are no time compare as false.
    let (now, exp, iat) = (wanted.now as f64, claims.exp, claims.iat);
    let current = exp + TOLERANCE as f64 > now && iat < now + TOLERANCE as f64 && iat > now - OLDEST as f64;
    if !current {
        return wrong("it is not valid at this time. Is the server's clock right?");
    }
    if wanted.nonce.is_empty() || claims.nonce != wanted.nonce {
        return wrong("it belongs to another sign-in");
    }
    if !is_subject(&claims.sub) {
        return wrong("it does not name anybody");
    }
    let names = [claims.email, claims.preferred_username, claims.name];
    let name = names.into_iter().flatten().map(|n| plain(&n)).find(|n| !n.is_empty());
    Ok(Identity { name: name.unwrap_or_else(|| claims.sub.clone()), subject: claims.sub })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::{Value, json};

    /// A provider's key, for tests.
    pub struct Signer(EcdsaKeyPair, &'static str);

    impl Signer {
        pub fn new(kid: &'static str) -> Self {
            Self(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(), kid)
        }

        pub fn keys(&self) -> String {
            let point = self.0.public_key().as_ref();
            let (x, y) = (URL_SAFE_NO_PAD.encode(&point[1..33]), URL_SAFE_NO_PAD.encode(&point[33..]));
            json!({ "keys": [{ "kty": "oct", "k": 1 }, { "kty": "EC", "crv": "P-256", "kid": self.1, "x": x, "y": y }] })
                .to_string()
        }

        pub fn with_header(&self, header: Value, claims: &Value) -> String {
            let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
            let message = format!("{}.{}", part(&header), part(claims));
            let signature = self.0.sign(&SystemRandom::new(), message.as_bytes()).unwrap();
            format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
        }

        pub fn sign(&self, claims: &Value) -> String {
            self.with_header(json!({ "alg": "ES256", "kid": self.1 }), claims)
        }
    }

    const NOW: i64 = 1_800_000_000;

    fn claims() -> Value {
        json!({ "iss": "https://id.example", "sub": "42", "aud": "me", "exp": NOW + 300, "iat": NOW, "nonce": "n",
                "email": "ann@id.example", "name": "Ann" })
    }

    fn with(name: &str, value: Value) -> Value {
        let mut all = claims();
        all[name] = value;
        all
    }

    fn try_it(token: &str, keys: &str) -> Result<Identity, Problem> {
        let wanted = Wanted { issuer: "https://id.example", client: "me", nonce: "n", now: NOW };
        check(token, &Keys::read(keys).unwrap(), &wanted)
    }

    #[test]
    fn a_good_token_names_somebody() {
        let signer = Signer::new("a");
        let good = |c: Value| try_it(&signer.sign(&c), &signer.keys()).unwrap();
        assert_eq!(good(claims()), Identity { subject: "42".into(), name: "ann@id.example".into() });
        assert_eq!(good(with("email", Value::Null)).name, "Ann");
        assert_eq!(good(with("aud", json!(["me"]))).subject, "42");
        let mut two = with("aud", json!(["me", "other"]));
        two["azp"] = json!("me");
        good(two);
        let no_kid = signer.with_header(json!({ "alg": "ES256" }), &claims());
        try_it(&no_kid, &signer.keys()).unwrap();
    }

    #[test]
    fn claims_that_do_not_fit_are_refused() {
        let signer = Signer::new("a");
        for bad in [
            with("iss", json!("https://id.example/")),
            with("aud", json!("other")),
            with("aud", json!(["me", "other"])),
            with("azp", json!("other")),
            with("exp", json!(NOW - 61)),
            with("iat", json!(NOW + 120)),
            with("iat", json!(NOW - 3600)),
            with("nonce", json!("m")),
            with("nonce", Value::Null),
            with("sub", json!("")),
            with("sub", json!("a\nb")),
            with("sub", json!("x".repeat(256))),
            with("sub", json!(42)),
        ] {
            let answer = try_it(&signer.sign(&bad), &signer.keys());
            assert!(matches!(answer, Err(Problem::Wrong(_))), "{bad}: {answer:?}");
        }
    }

    #[test]
    fn only_the_providers_signature_counts() {
        let (signer, thief) = (Signer::new("a"), Signer::new("a"));
        let refused = |token: &str| try_it(token, &signer.keys()).unwrap_err();
        assert!(matches!(refused(&thief.sign(&claims())), Problem::Wrong(why) if why.contains("signature")));
        assert_eq!(refused(&Signer::new("b").sign(&claims())), Problem::UnknownKey);
        // Without a signature, and signed with something that is no secret.
        for alg in ["none", "None", "HS256", "RS256", "ES384", ""] {
            let token = signer.with_header(json!({ "alg": alg, "kid": "a" }), &claims());
            assert!(matches!(refused(&token), Problem::Wrong(_)), "{alg}");
        }
        let good = signer.sign(&claims());
        let mut parts: Vec<_> = good.split('.').collect();
        assert!(matches!(refused(&format!("{}.{}.", parts[0], parts[1])), Problem::Wrong(_)));
        let other = URL_SAFE_NO_PAD.encode(with("sub", json!("1")).to_string());
        parts[1] = &other;
        assert!(matches!(refused(&parts.join(".")), Problem::Wrong(_)));
        assert!(matches!(refused(&format!("{good}.x")), Problem::Wrong(_)));
        assert!(matches!(refused("a.b"), Problem::Wrong(_)));
        let critical = signer.with_header(json!({ "alg": "ES256", "kid": "a", "crit": ["b64"] }), &claims());
        assert!(matches!(refused(&critical), Problem::Wrong(_)));
    }

    #[test]
    fn rsa_works_too() {
        use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
        use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = PublicKeyComponents::<Vec<u8>>::from(pair.public_key());
        let part = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
        let keys = json!({ "keys": [{ "kty": "RSA", "use": "sig", "n": part(&public.n), "e": part(&public.e) }] });
        let head = part(json!({ "alg": "RS256" }).to_string().as_bytes());
        let message = format!("{head}.{}", part(claims().to_string().as_bytes()));
        let mut signature = vec![0; pair.public_modulus_len()];
        pair.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), message.as_bytes(), &mut signature).unwrap();
        try_it(&format!("{message}.{}", part(&signature)), &keys.to_string()).unwrap();
        signature[9] ^= 1;
        assert!(try_it(&format!("{message}.{}", part(&signature)), &keys.to_string()).is_err());
    }
}
