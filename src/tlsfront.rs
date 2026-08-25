//! TLS frontend: dynamic certificate resolver shared by TCP-TLS and HTTP/3,
//! with an ACME TLS-ALPN-01 challenge slot.

use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};

/// Chooses the served certificate: normal traffic gets the active key pair,
/// connections negotiating ALPN "tlsalpn" get the pending ACME challenge cert.
#[derive(Debug)]
pub struct DynCertResolver {
    active: ArcSwap<CertifiedKey>,
    challenge: Mutex<Option<(String, Arc<CertifiedKey>)>>,
}

impl DynCertResolver {
    pub fn with_active(active: CertifiedKey) -> Self {
        Self {
            active: ArcSwap::from_pointee(active),
            challenge: Mutex::new(None),
        }
    }

    pub fn set_active(&self, ck: CertifiedKey) {
        self.active.store(Arc::new(ck));
    }

    pub fn set_challenge(&self, sni: &str, ck: CertifiedKey) {
        *self.challenge.lock().unwrap() = Some((sni.to_ascii_lowercase(), Arc::new(ck)));
    }

    pub fn clear_challenge(&self) {
        *self.challenge.lock().unwrap() = None;
    }
}

impl ResolvesServerCert for DynCertResolver {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let is_alpn01 = hello
            .alpn()
            .map(|mut it| it.any(|a| a == b"tlsalpn"))
            .unwrap_or(false);
        if is_alpn01 {
            let guard = self.challenge.lock().ok()?;
            let (sni, ck) = guard.as_ref()?;
            if hello.server_name()?.eq_ignore_ascii_case(sni) {
                return Some(ck.clone());
            }
            return None;
        }
        Some(self.active.load_full())
    }
}

/// A configured TLS listener: immutable handshake config driven by a swappable resolver.
pub struct TlsFrontend {
    pub config: Arc<rustls::ServerConfig>,
    pub resolver: Arc<DynCertResolver>,
}

fn server_config(
    resolver: Arc<DynCertResolver>,
    alpn: &[&[u8]],
) -> Result<Arc<rustls::ServerConfig>, String> {
    let mut sc = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    sc.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(sc))
}

/// Frontend backed by PEM files on disk (static certificates).
pub fn static_frontend(cert_path: &str, key_path: &str) -> Result<Arc<TlsFrontend>, String> {
    let ck = load_certified_key(cert_path, key_path)?;
    let resolver = Arc::new(DynCertResolver::with_active(ck));
    let config = server_config(resolver.clone(), &[b"h2", b"http/1.1"])?;
    Ok(Arc::new(TlsFrontend { config, resolver }))
}

/// Frontend for ACME: starts with a placeholder cert, swapped on issuance.
pub fn dynamic_frontend() -> Result<Arc<TlsFrontend>, String> {
    let resolver = Arc::new(DynCertResolver::with_active(placeholder_cert()));
    let config = server_config(resolver.clone(), &[b"h2", b"http/1.1", b"tlsalpn"])?;
    Ok(Arc::new(TlsFrontend { config, resolver }))
}

pub fn load_certified_key(cert_path: &str, key_path: &str) -> Result<CertifiedKey, String> {
    let pem = std::fs::read(cert_path).map_err(|e| format!("cert {cert_path}: {e}"))?;
    let certs: Vec<CertificateDer> = rustls_pemfile::certs(&mut pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cert parse {cert_path}: {e}"))?;
    let key_pem = std::fs::read(key_path).map_err(|e| format!("key {key_path}: {e}"))?;
    let key: PrivateKeyDer = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|e| format!("key parse {key_path}: {e}"))?
        .ok_or_else(|| format!("key {key_path}: no private key"))?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| format!("key unsupported: {e}"))?;
    Ok(CertifiedKey::new(certs, signing))
}

/// Self-signed stand-in until ACME completes (handshakes fail cleanly meanwhile).
pub fn placeholder_cert() -> CertifiedKey {
    challenge_like_cert("hyo.placeholder", None)
}

/// RFC 8737 TLS-ALPN-01 challenge certificate.
pub fn tls_alpn_challenge_cert(
    domain: &str,
    key_auth_digest: impl AsRef<[u8]>,
) -> Result<CertifiedKey, String> {
    Ok(challenge_like_cert(domain, Some(key_auth_digest.as_ref())))
}

fn challenge_like_cert(domain: &str, acme_digest: Option<&[u8]>) -> CertifiedKey {
    let kp =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256 key");
    let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).expect("params");
    if let Some(digest) = acme_digest {
        params
            .custom_extensions
            .push(rcgen::CustomExtension::new_acme_identifier(digest));
    }
    let cert = params.self_signed(&kp).expect("self-signed");
    CertifiedKey::new(
        vec![cert.der().clone()],
        Arc::new(RingP256Signer {
            pkcs8: kp.serialize_der(),
        }),
    )
}

// --- glue so the rcgen-generated P256 key can sign rustls handshakes ---

#[derive(Clone, Debug)]
struct RingP256Signer {
    pkcs8: Vec<u8>,
}

impl SigningKey for RingP256Signer {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        use rustls::SignatureScheme;
        if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}

impl rustls::sign::Signer for RingP256Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        use ring::signature::KeyPair as _;
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &self.pkcs8,
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|e| rustls::Error::General(format!("ring key: {e}")))?;
        let sig = key
            .sign(&ring::rand::SystemRandom::new(), message)
            .map_err(|e| rustls::Error::General(format!("ring sign: {e}")))?;
        Ok(sig.as_ref().to_vec())
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

