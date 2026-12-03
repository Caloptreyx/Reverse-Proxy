//! Certificates: custom uploads, Let's Encrypt issuance with rate-limit
//! protection, reuse and expiry tracking.
use super::{Ctx, invalid, upstream};
use crate::{
    db::{CertificateMode, CleanupJob, CleanupTask, Issuance, Proxy, ProxyStatus},
    npm::{self, DnsChallenge, NpmCertificate, NpmClient},
    rules::{backoff, forward, marker},
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::{collections::HashSet, net::IpAddr, time::Duration};
use utoipa::ToSchema;

/// Status message marker set when an explicit certificate renewal is requested.
pub const RENEWAL_REQUESTED_MESSAGE: &str = "Certificate renewal requested";

/// Result of a live DNS preflight check against `settings.dns_target`.
#[derive(ToSchema, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct DnsCheckResult {
    pub domain: String,
    pub expected_target: Option<String>,
    pub resolved_ips: Vec<String>,
    pub matches: bool,
    pub message: String,
}

/// Formats a live DNS preflight check from resolved domain and target IPs.
pub fn format_dns_check(
    domain: &str,
    expected_target: Option<&str>,
    resolved: &[IpAddr],
    target_ips: &[IpAddr],
) -> DnsCheckResult {
    let resolved_ips: Vec<String> = resolved.iter().map(|ip| ip.to_string()).collect();

    let Some(target) = expected_target else {
        return DnsCheckResult {
            domain: domain.to_string(),
            expected_target: None,
            resolved_ips,
            matches: false,
            message: "DNS preflight is not configured — an administrator has not set a DNS target."
                .to_string(),
        };
    };

    match forward::compare_preflight(domain, resolved, target_ips) {
        forward::PreflightCheck::Pass => DnsCheckResult {
            domain: domain.to_string(),
            expected_target: Some(target.to_string()),
            resolved_ips,
            matches: true,
            message: format!("DNS points to {target} — ready for Let's Encrypt!"),
        },
        forward::PreflightCheck::Fail(reason) => DnsCheckResult {
            domain: domain.to_string(),
            expected_target: Some(target.to_string()),
            resolved_ips,
            matches: false,
            message: reason,
        },
        forward::PreflightCheck::TargetUnresolved => DnsCheckResult {
            domain: domain.to_string(),
            expected_target: Some(target.to_string()),
            resolved_ips,
            matches: false,
            message: format!(
                "Could not resolve the configured DNS target `{target}` right now — please try again later."
            ),
        },
    }
}

/// Runs a live DNS lookup for `domain` and compares it against `settings.dns_target`.
pub async fn check_dns(ctx: &Ctx, domain: &str) -> DnsCheckResult {
    let expected_target = ctx.settings.dns_target();
    let resolved = lookup_bounded(domain).await;
    let target_ips = match expected_target {
        Some(target) => match forward::target_as_ip(target) {
            Some(ip) => vec![ip],
            None => lookup_bounded(target).await,
        },
        None => Vec::new(),
    };
    format_dns_check(domain, expected_target, &resolved, &target_ips)
}

async fn lookup_bounded(host: &str) -> Vec<IpAddr> {
    tokio::time::timeout(Duration::from_secs(5), lookup(host))
        .await
        .unwrap_or_default()
}

pub struct CustomCertificate<'a> {
    pub certificate: &'a str,
    pub key: &'a str,
    pub intermediate: Option<&'a str>,
}

impl<'a> CustomCertificate<'a> {
    pub fn from_parts(
        certificate: Option<&'a str>,
        key: Option<&'a str>,
        intermediate: Option<&'a str>,
    ) -> Result<Option<Self>, anyhow::Error> {
        let certificate = certificate.map(str::trim).filter(|s| !s.is_empty());
        let key = key.map(str::trim).filter(|s| !s.is_empty());
        match (certificate, key) {
            (None, None) => Ok(None),
            (Some(certificate), Some(key)) => Ok(Some(Self {
                certificate,
                key,
                intermediate: intermediate.map(str::trim).filter(|s| !s.is_empty()),
            })),
            _ => Err(invalid("both the certificate and its private key are required")),
        }
    }
}

/// Uploads a custom certificate and attaches it to the proxy (the caller
/// pushes the host and saves). Returns a previously owned certificate that
/// is now unused and should be cleaned up.
pub async fn install_custom(
    ctx: &Ctx,
    client: &NpmClient,
    proxy: &mut Proxy,
    input: &CustomCertificate<'_>,
) -> Result<Option<i64>, anyhow::Error> {
    let certificate = client
        .create_custom_certificate(
            &marker::cert_nice_name(&ctx.instance_id, proxy.uuid),
            &proxy.domain,
            input.certificate,
            input.key,
            input.intermediate,
        )
        .await
        .map_err(|err| match err.downcast_ref::<npm::NpmError>() {
            Some(rejected) if rejected.status.is_client_error() => {
                invalid(format!("the certificate was rejected: {}", rejected.readable()))
            }
            _ => upstream(err),
        })?;

    let replaced = previously_owned(proxy);
    proxy.certificate_mode = CertificateMode::Custom;
    proxy.attach_certificate(certificate.id, true, certificate.expires_at());
    proxy.issue_attempts = 0;
    proxy.next_attempt = None;
    proxy.set_status(ProxyStatus::Live, None);
    Ok(replaced)
}

/// The owned certificate currently attached, for cleanup after replacing it.
pub fn previously_owned(proxy: &Proxy) -> Option<i64> {
    proxy
        .certificate_owned
        .then(|| proxy.certificate_id())
        .flatten()
}

/// Selects an existing shared NPM certificate covering `domain` that stays
/// valid beyond `valid_until`, excluding custom uploaded certificates and any
/// certificate owned by this panel so tenants never inherit another tenant's
/// certificate.
pub(crate) fn select_reusable(
    certificates: &[NpmCertificate],
    instance_id: &str,
    owned_ids: &HashSet<i64>,
    domain: &str,
    valid_until: DateTime<Utc>,
) -> Option<NpmCertificate> {
    certificates
        .iter()
        .filter(|certificate| certificate.provider != "other")
        .filter(|certificate| !marker::is_owned_cert_nice_name(&certificate.nice_name, instance_id))
        .filter(|certificate| !owned_ids.contains(&certificate.id))
        .filter(|certificate| npm::covers_domain(&certificate.domain_names, domain))
        .filter(|certificate| certificate.expires_at().is_some_and(|at| at > valid_until))
        .max_by_key(|certificate| certificate.expires_at())
        .cloned()
}

/// An existing NPM certificate covering `domain` that stays valid beyond the
/// warning window.
async fn reusable(
    ctx: &Ctx,
    client: &NpmClient,
    domain: &str,
) -> Result<Option<NpmCertificate>, anyhow::Error> {
    let valid_until = Utc::now() + ctx.settings.warning_window();
    let mut owned_ids = Proxy::owned_certificate_ids(ctx.db()).await?;
    for task in CleanupTask::all(ctx.db()).await? {
        if let Some(CleanupJob::Certificate { id }) = task.job() {
            owned_ids.insert(id);
        }
    }
    let certificates = client.certificates().await?;
    Ok(select_reusable(
        &certificates,
        &ctx.instance_id,
        &owned_ids,
        domain,
        valid_until,
    ))
}

/// DNS-01 via Cloudflare for Subdomain Manager domains hosted there.
async fn dns_challenge(ctx: &Ctx, proxy: &Proxy) -> Result<Option<DnsChallenge>, anyhow::Error> {
    let Some(domain_uuid) = proxy.managed_domain_uuid else {
        return Ok(None);
    };
    if !crate::sm::is_active(&ctx.state).await {
        return Ok(None);
    }

    match crate::sm::domain_by_uuid(ctx.db(), domain_uuid).await? {
        Some(domain) if domain.provider == "cloudflare" => Ok(Some(DnsChallenge::cloudflare(
            &domain.decrypt_credential(ctx.db()).await?,
            ctx.settings.dns_propagation_seconds,
        ))),
        _ => Ok(None),
    }
}

async fn lookup(host: &str) -> Vec<IpAddr> {
    match tokio::net::lookup_host((host, 80)).await {
        Ok(addresses) => {
            let mut ips: Vec<IpAddr> = addresses.map(|address| address.ip()).collect();
            ips.sort();
            ips.dedup();
            ips
        }
        Err(_) => Vec::new(),
    }
}

/// HTTP-01 preflight: the domain must resolve to the DNS target.
async fn preflight(domain: &str, target: &str) -> forward::PreflightCheck {
    let target_ips = match forward::target_as_ip(target) {
        Some(ip) => vec![ip],
        None => lookup(target).await,
    };
    forward::compare_preflight(domain, &lookup(domain).await, &target_ips)
}

/// One issuance step for a proxy that needs a Let's Encrypt certificate.
/// Updates status, schedule and certificate on the proxy; the caller pushes
/// the host when a certificate got attached, and saves.
pub async fn issue(ctx: &Ctx, client: &NpmClient, proxy: &mut Proxy) -> Result<(), anyhow::Error> {
    let now = Utc::now();

    let dns = dns_challenge(ctx, proxy).await?;
    // Run HTTP-01 preflight before certificate reuse so tenants cannot claim a
    // domain they don't point at the proxy via an existing wildcard certificate.
    if dns.is_none()
        && let Some(target) = ctx.settings.dns_target()
    {
        match preflight(&proxy.domain, target).await {
            forward::PreflightCheck::Pass => {}
            forward::PreflightCheck::Fail(reason) => {
                proxy.set_status(ProxyStatus::PendingDns, Some(reason));
                proxy.next_attempt =
                    Some(now + backoff::preflight_retry_interval(proxy.created, now));
                return Ok(());
            }
            forward::PreflightCheck::TargetUnresolved => {
                proxy.set_status(
                    ProxyStatus::PendingDns,
                    Some(format!(
                        "Could not resolve the configured DNS target `{target}` - retrying shortly"
                    )),
                );
                proxy.next_attempt =
                    Some(now + backoff::preflight_retry_interval(proxy.created, now));
                return Ok(());
            }
        }
    }

    if ctx.settings.reuse_certificates
        && let Some(certificate) = reusable(ctx, client, &proxy.domain).await?
    {
        proxy.attach_certificate(certificate.id, false, certificate.expires_at());
        proxy.issue_attempts = 0;
        proxy.set_status(ProxyStatus::Live, None);
        return Ok(());
    }

    let (hour, week) = Issuance::windows(ctx.db(), &proxy.domain).await?;
    if let Some(at) = backoff::rate_limit_next_attempt(
        now,
        &hour,
        &week,
        backoff::MAX_ISSUANCES_PER_HOUR,
        backoff::MAX_ISSUANCES_PER_DOMAIN_PER_WEEK,
    ) {
        proxy.set_status(
            ProxyStatus::Issuing,
            Some(format!(
                "Waiting for the Let's Encrypt rate-limit window, next attempt at {}",
                at.format("%Y-%m-%d %H:%M UTC")
            )),
        );
        proxy.next_attempt = Some(at);
        return Ok(());
    }

    // Serialize certbot invocations across the worker and periodic sync.
    let _certbot = super::CERTBOT_LOCK.lock().await;

    // a failed login never reaches certbot - don't count it as an attempt
    client.server().await?;
    proxy.last_attempt = Some(now);

    match client
        .create_letsencrypt_certificate(&proxy.domain, dns.as_ref())
        .await
    {
        Ok(certificate) => {
            Issuance::record(ctx.db(), &proxy.domain, true).await;
            proxy.attach_certificate(certificate.id, true, certificate.expires_at());
            proxy.issue_attempts = 0;
            proxy.set_status(ProxyStatus::Live, None);
        }
        Err(err) => {
            // an unreachable NPM never ran certbot; anything else may have
            // reached Let's Encrypt and counts against the quota
            let never_sent = err
                .downcast_ref::<reqwest::Error>()
                .is_some_and(|err| err.is_connect());
            if never_sent {
                return Err(err);
            }

            Issuance::record(ctx.db(), &proxy.domain, false).await;
            proxy.issue_attempts += 1;
            proxy.set_status(ProxyStatus::Failed, Some(npm::readable_error(&err)));
            proxy.next_attempt =
                backoff::backoff_after_failure(proxy.issue_attempts).map(|delay| now + delay);
        }
    }

    Ok(())
}

pub enum ExpiryState {
    Valid,
    Expiring(DateTime<Utc>),
    Expired(DateTime<Utc>),
}

pub fn expiry_state(
    expires: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    warning: chrono::Duration,
) -> ExpiryState {
    match expires {
        Some(at) if at <= now => ExpiryState::Expired(at),
        Some(at) if at <= now + warning => ExpiryState::Expiring(at),
        _ => ExpiryState::Valid,
    }
}

const EXPIRY_PREFIX: &str = "The certificate expires on";

/// Updates a live/expired proxy's status from its certificate's expiry and
/// renews owned Let's Encrypt certificates NPM failed to renew in time.
pub async fn refresh_expiry(
    ctx: &Ctx,
    client: &NpmClient,
    proxy: &mut Proxy,
    certificate: &NpmCertificate,
) {
    let now = Utc::now();
    proxy.certificate_expires = certificate.expires_at();

    let state = expiry_state(proxy.certificate_expires, now, ctx.settings.warning_window());
    if !matches!(state, ExpiryState::Valid)
        && certificate.is_letsencrypt()
        && proxy.certificate_owned
        && ctx.settings.allow_letsencrypt
        && renew(ctx, client, proxy, certificate.id).await
    {
        proxy.set_status(ProxyStatus::Live, None);
        return;
    }

    match state {
        ExpiryState::Expired(at) => proxy.set_status(
            ProxyStatus::Failed,
            Some(format!(
                "The certificate expired on {}{}",
                at.format("%Y-%m-%d"),
                if proxy.certificate_mode == CertificateMode::Custom {
                    " - upload a new one"
                } else {
                    ""
                }
            )),
        ),
        ExpiryState::Expiring(at) if proxy.status == ProxyStatus::Live => proxy.status_message =
            Some(format!("{EXPIRY_PREFIX} {}", at.format("%Y-%m-%d"))),
        ExpiryState::Valid
            if proxy.status == ProxyStatus::Live
                && proxy
                    .status_message
                    .as_deref()
                    .is_some_and(|message| message.starts_with(EXPIRY_PREFIX)) =>
        {
            proxy.status_message = None
        }
        _ => {}
    }
}

/// Rate-limited renewal. Returns whether a fresh certificate is in place.
pub(crate) async fn renew(ctx: &Ctx, client: &NpmClient, proxy: &mut Proxy, id: i64) -> bool {
    let Ok((hour, week)) = Issuance::windows(ctx.db(), &proxy.domain).await else {
        return false;
    };
    if backoff::rate_limit_next_attempt(
        Utc::now(),
        &hour,
        &week,
        backoff::MAX_ISSUANCES_PER_HOUR,
        backoff::MAX_ISSUANCES_PER_DOMAIN_PER_WEEK,
    )
    .is_some()
    {
        return false;
    }

    let _certbot = super::CERTBOT_LOCK.lock().await;

    match client.renew_certificate(id).await {
        Ok(certificate) => {
            Issuance::record(ctx.db(), &proxy.domain, true).await;
            proxy.certificate_expires = certificate.expires_at();
            matches!(
                expiry_state(proxy.certificate_expires, Utc::now(), ctx.settings.warning_window()),
                ExpiryState::Valid
            )
        }
        Err(err) => {
            Issuance::record(ctx.db(), &proxy.domain, false).await;
            tracing::warn!(proxy = %proxy.uuid, "certificate renewal failed: {err:?}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_states() {
        let now = Utc::now();
        let warning = chrono::Duration::days(14);
        assert!(matches!(expiry_state(None, now, warning), ExpiryState::Valid));
        assert!(matches!(
            expiry_state(Some(now + chrono::Duration::days(30)), now, warning),
            ExpiryState::Valid
        ));
        assert!(matches!(
            expiry_state(Some(now + chrono::Duration::days(3)), now, warning),
            ExpiryState::Expiring(_)
        ));
        assert!(matches!(
            expiry_state(Some(now - chrono::Duration::days(1)), now, warning),
            ExpiryState::Expired(_)
        ));
    }

    #[test]
    fn custom_certificate_parts() {
        assert!(CustomCertificate::from_parts(None, Some(" "), None).unwrap().is_none());
        assert!(CustomCertificate::from_parts(Some("c"), None, None).is_err());
        let parts = CustomCertificate::from_parts(Some(" c "), Some("k"), Some(""))
            .unwrap()
            .unwrap();
        assert_eq!(parts.certificate, "c");
        assert!(parts.intermediate.is_none());
    }

    #[test]
    fn select_reusable_excludes_owned_and_custom_certs() {
        let now = Utc::now();
        let valid_until = now + chrono::Duration::days(14);
        let far = (now + chrono::Duration::days(60))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let farther = (now + chrono::Duration::days(80))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let soon = (now + chrono::Duration::days(5))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();

        let make = |id: i64, provider: &str, nice_name: &str, domains: &[&str], expires: &str| {
            NpmCertificate {
                id,
                provider: provider.to_string(),
                nice_name: nice_name.to_string(),
                domain_names: domains.iter().map(|s| (*s).to_string()).collect(),
                expires_on: Some(expires.to_string()),
            }
        };

        let owned_nice = marker::cert_nice_name("inst1", uuid::Uuid::new_v4());
        let certs = vec![
            // custom uploaded cert -> must NOT be reused
            make(1, "other", "wildcard", &["*.example.com"], &farther),
            // panel-owned by nice_name -> must NOT be reused
            make(2, "letsencrypt", &owned_nice, &["*.example.com"], &farther),
            // panel-owned by DB id -> must NOT be reused
            make(3, "letsencrypt", "tenant.example.com", &["*.example.com"], &farther),
            // expiring too soon -> must NOT be reused
            make(4, "letsencrypt", "admin-wc-old", &["*.example.com"], &soon),
            // admin-created LE wildcard -> reusable
            make(5, "letsencrypt", "admin-wc", &["*.example.com"], &far),
        ];

        let owned_ids = HashSet::from([3]);
        let chosen = select_reusable(&certs, "inst1", &owned_ids, "app.example.com", valid_until)
            .expect("admin wildcard should be reusable");
        assert_eq!(chosen.id, 5);

        // If only owned/custom certs exist, nothing is reused
        let none = select_reusable(&certs[..4], "inst1", &owned_ids, "app.example.com", valid_until);
        assert!(none.is_none());
    }

    #[test]
    fn format_dns_check_handles_match_mismatch_unresolved_and_unconfigured() {
        let target_ip: IpAddr = "203.0.113.10".parse().unwrap();
        let other_ip: IpAddr = "198.51.100.20".parse().unwrap();

        let ok = format_dns_check(
            "play.example.com",
            Some("proxy.example.com"),
            &[target_ip],
            &[target_ip],
        );
        assert!(ok.matches);
        assert_eq!(ok.expected_target.as_deref(), Some("proxy.example.com"));
        assert_eq!(ok.resolved_ips, vec!["203.0.113.10"]);
        assert!(ok.message.contains("proxy.example.com"));

        let mismatch = format_dns_check(
            "play.example.com",
            Some("203.0.113.10"),
            &[other_ip],
            &[target_ip],
        );
        assert!(!mismatch.matches);
        assert_eq!(mismatch.resolved_ips, vec!["198.51.100.20"]);
        assert!(mismatch.message.contains("198.51.100.20"));
        assert!(mismatch.message.contains("203.0.113.10"));

        let missing = format_dns_check("play.example.com", Some("203.0.113.10"), &[], &[target_ip]);
        assert!(!missing.matches);
        assert!(missing.resolved_ips.is_empty());
        assert!(missing.message.contains("does not resolve"));

        let target_unresolved = format_dns_check(
            "play.example.com",
            Some("bad.target.invalid"),
            &[other_ip],
            &[],
        );
        assert!(!target_unresolved.matches);
        assert!(target_unresolved.message.contains("bad.target.invalid"));

        let unconfigured = format_dns_check("play.example.com", None, &[other_ip], &[]);
        assert!(!unconfigured.matches);
        assert!(unconfigured.expected_target.is_none());
        assert_eq!(unconfigured.resolved_ips, vec!["198.51.100.20"]);
        assert!(unconfigured.message.to_lowercase().contains("not configured"));
    }
}
