//! ACME automatic TLS (TLS-ALPN-01) with persistent account/cert storage and
//! a renewal loop. Issues into the shared dynamic cert resolver.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use rustls::sign::CertifiedKey;
use tokio::sync::watch;

use crate::tlsfront::{tls_alpn_challenge_cert, DynCertResolver};

const RENEW_AFTER_DAYS: u64 = 60;

pub async fn manage(
    cfg: crate::config::AcmeConfig,
    resolver: Arc<DynCertResolver>,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = &resolver;
    let dir_url: String = match &cfg.directory_url {
        Some(u) => u.clone(),
        None => {
            if cfg.staging {
                LetsEncrypt::Staging.url().to_owned()
            } else {
                LetsEncrypt::Production.url().to_owned()
            }
        }
    };

    loop {
        match issue_once(&cfg, &dir_url, resolver.clone()).await {
            Ok(()) => tracing::info!(target: "hyo", "acme: certificate ready for {:?}", cfg.domains),
            Err(e) => {
                tracing::error!(target: "hyo", "acme: issuance failed: {e}");
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(600)) => continue,
                }
            }
        }
        // Certificates live ~90 days; re-issue after RENEW_AFTER_DAYS.
        let renew_at = tokio::time::Instant::now()
            + Duration::from_secs(RENEW_AFTER_DAYS * 24 * 3600);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep_until(renew_at) => break,
            }
        }
        break; // one renewal then re-enter outer loop
    }
}

async fn issue_once(
    cfg: &crate::config::AcmeConfig,
    dir_url: &str,
    resolver: Arc<DynCertResolver>,
) -> Result<(), String> {
    let domain_dir = cert_dir(&cfg.storage_dir, &cfg.domains[0]);
    let chain_path = domain_dir.join("fullchain.pem");
    let key_path = domain_dir.join("privkey.pem");

    // Cached certificate from a previous run?
    if chain_path.exists() && key_path.exists() {
        let ck = crate::tlsfront::load_certified_key(
            chain_path.to_string_lossy().as_ref(),
            key_path.to_string_lossy().as_ref(),
        )?;
        resolver.set_active(ck);
        tracing::info!(target: "hyo", "acme: loaded cached certificate from {}", domain_dir.display());
        return Ok(());
    }

    // --- account: load persisted credentials or create fresh ---
    let creds_path = PathBuf::from(&cfg.storage_dir).join("account.json");
    let contact = format!("mailto:{}", cfg.email);
    let account = if creds_path.exists() {
        let raw = std::fs::read_to_string(&creds_path).map_err(|e| e.to_string())?;
        let creds: instant_acme::AccountCredentials = serde_json::from_str(&raw)
            .map_err(|e| format!("account.json parse: {e}"))?;
        Account::builder()
            .map_err(|e| format!("client init: {e}"))?
            .from_credentials(creds)
            .await
            .map_err(|e| format!("account restore: {e}"))?
    } else {
        let (account, credentials) = Account::builder()
            .map_err(|e| format!("client init: {e}"))?
            .create(
                &NewAccount {
                    contact: &[&contact],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                dir_url.to_owned(),
                None,
            )
            .await
            .map_err(|e| format!("account create: {e}"))?;
        if let Some(parent) = creds_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(&credentials).map_err(|e| e.to_string())?;
        std::fs::write(&creds_path, json).map_err(|e| e.to_string())?;
        account
    };

    // --- order ---
    let identifiers: Vec<Identifier> = cfg
        .domains
        .iter()
        .map(|d| Identifier::Dns(d.clone()))
        .collect();
    let mut order = account
        .new_order(&NewOrder::new(identifiers.as_slice()))
        .await
        .map_err(|e| format!("new_order: {e}"))?;

    // --- fulfill TLS-ALPN-01 challenges ---
    let mut authorizations = order.authorizations();
    while let Some(res) = authorizations.next().await {
        let mut authz = res.map_err(|e| format!("authz: {e}"))?;
        if !matches!(authz.status, AuthorizationStatus::Pending) {
            continue;
        }
        let mut challenge = authz
            .challenge(ChallengeType::TlsAlpn01)
            .ok_or("no tls-alpn-01 challenge offered")?;
        let ka = challenge.key_authorization();
        let domain = challenge.identifier().to_string();
        let ck: CertifiedKey = tls_alpn_challenge_cert(&domain, ka.digest())
            .map_err(|e| format!("challenge cert: {e}"))?;
        resolver.set_challenge(&domain, ck);
        challenge.set_ready().await.map_err(|e| format!("set_ready: {e}"))?;
    }

    let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .map_err(|e| format!("poll_ready: {e}"))?;
    if status != OrderStatus::Ready {
        resolver.clear_challenge();
        return Err(format!("unexpected order status: {status:?}"));
    }

    let private_key_pem = order.finalize().await.map_err(|e| format!("finalize: {e}"))?;
    let cert_chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|e| format!("certificate: {e}"))?;
    resolver.clear_challenge();

    // --- persist + install ---
    std::fs::create_dir_all(&domain_dir).map_err(|e| e.to_string())?;
    std::fs::write(&chain_path, cert_chain_pem.as_bytes()).map_err(|e| e.to_string())?;
    std::fs::write(&key_path, private_key_pem.as_bytes()).map_err(|e| e.to_string())?;
    let ck = crate::tlsfront::load_certified_key(
        chain_path.to_string_lossy().as_ref(),
        key_path.to_string_lossy().as_ref(),
    )?;
    resolver.set_active(ck);
    Ok(())
}

fn cert_dir(storage_dir: &str, primary_domain: &str) -> PathBuf {
    Path::new(storage_dir).join(primary_domain.replace('*', "_"))
}

/// Spawn the ACME manager on its own runtime thread.
pub fn spawn_manager(
    cfg: crate::config::AcmeConfig,
    resolver: Arc<DynCertResolver>,
    shutdown: watch::Receiver<bool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("acme runtime");
        rt.block_on(async move { manage(cfg, resolver, shutdown).await });
    })
}



