//! Proxy lifecycle: create, update, delete, retry and reactions to panel
//! events.
use super::{
    Ctx, certificates, hosts, invalid, is_rejection, managed, upstream, user_error,
    validate::{self, DomainRequest, FlagsInput},
    wake_worker,
};
use crate::{
    db::{CertificateMode, CleanupJob, Issuance, NewProxy, Proxy, ProxyFlags, ProxyStatus},
    rules::backoff,
};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use shared::models::{server::Server, server_allocation::ServerAllocation};
use sqlx::types::Json;
use uuid::Uuid;

pub struct CreateInput<'a> {
    pub domain: DomainRequest<'a>,
    pub allocation_uuid: Uuid,
    pub forward_scheme: Option<&'a str>,
    pub flags: FlagsInput,
    pub certificate_mode: &'a str,
    pub custom_certificate: Option<certificates::CustomCertificate<'a>>,
    pub advanced_config: Option<&'a str>,
}

pub struct UpdateInput<'a> {
    pub allocation_uuid: Option<Uuid>,
    pub forward_scheme: Option<&'a str>,
    pub flags: FlagsInput,
    pub certificate_mode: Option<&'a str>,
    pub custom_certificate: Option<certificates::CustomCertificate<'a>>,
    pub advanced_config: Option<&'a str>,
    pub enabled: Option<bool>,
}

async fn verify_allocation(
    ctx: &Ctx,
    server: &Server,
    allocation_uuid: Uuid,
) -> Result<(), anyhow::Error> {
    ServerAllocation::by_server_uuid_uuid(ctx.db(), server.uuid, allocation_uuid)
        .await?
        .map(|_| ())
        .ok_or_else(|| invalid("the allocation does not belong to this server"))
}

const ALLOCATION_REMOVED: &str = "The port this proxy pointed at was removed - choose a new one.";

pub async fn create(
    ctx: &Ctx,
    server: &Server,
    limit: i32,
    input: CreateInput<'_>,
) -> Result<Proxy, anyhow::Error> {
    let client = ctx.client()?;

    if Proxy::count_by_server_uuid(ctx.db(), server.uuid).await? >= i64::from(limit) {
        return Err(invalid(format!(
            "this server has reached its limit of {limit} reverse proxies"
        )));
    }
    verify_allocation(ctx, server, input.allocation_uuid).await?;

    let resolved = validate::resolve_domain(ctx, input.domain).await?;
    let forward_scheme = validate::scheme(input.forward_scheme)?;
    let certificate_mode = validate::certificate_mode(ctx, input.certificate_mode)?;
    if certificate_mode == CertificateMode::Custom && input.custom_certificate.is_none() {
        return Err(invalid("upload a certificate and its private key"));
    }
    let advanced_config = validate::advanced_config(ctx, input.advanced_config)?.unwrap_or_default();

    let mut proxy = Proxy::insert_within_limit(
        ctx.db(),
        limit,
        NewProxy {
            server_uuid: server.uuid,
            allocation_uuid: input.allocation_uuid,
            domain: &resolved.fqdn,
            managed_domain_uuid: resolved.managed.as_ref().map(|(domain, _)| domain.uuid),
            managed_name: resolved.managed.as_ref().map(|(_, name)| name.as_str()),
            forward_scheme: &forward_scheme,
            flags: input.flags.apply(ProxyFlags::from(&ctx.settings.defaults)),
            advanced_config: &advanced_config,
            certificate_mode,
        },
    )
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            super::conflict("this domain is already used by another proxy")
        }
        _ => err.into(),
    })?
    .ok_or_else(|| {
        invalid(format!(
            "this server has reached its limit of {limit} reverse proxies"
        ))
    })?;

    let provisioned = async {
        if let Some((domain, _)) = &resolved.managed {
            proxy.managed_dns_records = Json(managed::create_records(ctx, domain, &proxy.domain).await?);
            proxy.save(ctx.db()).await?;
        }

        match &input.custom_certificate {
            Some(custom) if certificate_mode == CertificateMode::Custom => {
                certificates::install_custom(ctx, &client, &mut proxy, custom).await?;
                hosts::push(ctx, &client, &mut proxy).await.map_err(upstream)?;
            }
            _ => {
                let pending = if certificate_mode == CertificateMode::Http {
                    ProxyStatus::Live
                } else {
                    ProxyStatus::Issuing
                };
                match hosts::push(ctx, &client, &mut proxy).await {
                    Ok(_) if pending == ProxyStatus::Live => proxy.set_status(pending, None),
                    Ok(_) => proxy.schedule_now(pending, None),
                    Err(err) if is_rejection(&err) => return Err(upstream(err)),
                    // the proxy manager is unreachable - the worker retries
                    Err(err) => proxy.schedule_now(
                        ProxyStatus::Issuing,
                        Some(format!(
                            "Waiting for the proxy manager: {}",
                            crate::npm::readable_error(&err)
                        )),
                    ),
                }
                wake_worker();
            }
        }

        proxy.save(ctx.db()).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;

    if let Err(err) = provisioned {
        hosts::remove_remote(ctx, &proxy).await;
        if let Err(delete) = proxy.delete(ctx.db()).await {
            tracing::error!(proxy = %proxy.uuid, "failed to roll back proxy: {delete:?}");
        }
        return Err(err);
    }

    Ok(proxy)
}

/// Applies an update. Returns the proxy and a warning when the change could
/// not reach the proxy manager yet.
pub async fn update(
    ctx: &Ctx,
    server: &Server,
    mut proxy: Proxy,
    input: UpdateInput<'_>,
) -> Result<(Proxy, Option<String>), anyhow::Error> {
    let client = ctx.client()?;

    let was_enabled = proxy.enabled;
    if let Some(enabled) = input.enabled {
        proxy.enabled = enabled;
    }

    let lost_port = proxy.allocation_uuid.is_none();
    if lost_port && input.allocation_uuid.is_none() && proxy.enabled {
        return Err(invalid("choose a new port for this proxy"));
    }

    if let Some(allocation_uuid) = input.allocation_uuid {
        verify_allocation(ctx, server, allocation_uuid).await?;
        proxy.allocation_uuid = Some(allocation_uuid);
    }
    if input.forward_scheme.is_some() {
        proxy.forward_scheme = validate::scheme(input.forward_scheme)?;
    }
    proxy.flags = input.flags.apply(proxy.flags);
    if let Some(config) = validate::advanced_config(ctx, input.advanced_config)? {
        proxy.advanced_config = config;
    }

    let requested_mode = input
        .certificate_mode
        .map(|mode| validate::certificate_mode(ctx, mode))
        .transpose()?;

    // certificate changes: (replaced owned certificate, freshly uploaded one)
    let mut replaced = None;
    let mut uploaded = None;
    let mut switched_to_letsencrypt = false;
    match (requested_mode.unwrap_or(proxy.certificate_mode), &input.custom_certificate) {
        (CertificateMode::Custom, Some(custom)) => {
            if !ctx.settings.allow_custom_certificates {
                return Err(invalid("uploading certificates is disabled"));
            }
            replaced = certificates::install_custom(ctx, &client, &mut proxy, custom).await?;
            uploaded = proxy.certificate_id();
        }
        (CertificateMode::Custom, None) if proxy.certificate_mode != CertificateMode::Custom => {
            return Err(invalid("upload a certificate and its private key"));
        }
        (CertificateMode::Letsencrypt, _) if proxy.certificate_mode != CertificateMode::Letsencrypt => {
            replaced = certificates::previously_owned(&proxy);
            proxy.detach_certificate();
            proxy.certificate_mode = CertificateMode::Letsencrypt;
            proxy.issue_attempts = 0;
            switched_to_letsencrypt = true;
        }
        (CertificateMode::Http, _) if proxy.certificate_mode != CertificateMode::Http => {
            replaced = certificates::previously_owned(&proxy);
            proxy.detach_certificate();
            proxy.certificate_mode = CertificateMode::Http;
            proxy.issue_attempts = 0;
            proxy.next_attempt = None;
            if !lost_port {
                proxy.set_status(ProxyStatus::Live, None);
            }
        }
        _ => {}
    }

    // a proxy that got its port back is live again when it has a
    // certificate or needs none, otherwise it goes back to the worker - as
    // does one that just switched to Let's Encrypt or was just re-enabled
    // without a certificate. Plain edits keep the retry schedule.
    let re_enabled = !was_enabled && proxy.enabled;
    let needs_certificate = proxy.certificate_mode != CertificateMode::Http;
    if lost_port && proxy.allocation_uuid.is_some() && (proxy.certificate_id().is_some() || !needs_certificate) {
        proxy.set_status(ProxyStatus::Live, None);
    } else if proxy.enabled
        && proxy.allocation_uuid.is_some()
        && (lost_port || switched_to_letsencrypt || re_enabled)
        && proxy.certificate_id().is_none()
        && proxy.certificate_mode == CertificateMode::Letsencrypt
    {
        proxy.issue_attempts = 0;
        proxy.schedule_now(ProxyStatus::Issuing, None);
        wake_worker();
    } else if re_enabled && proxy.next_attempt.is_some_and(|at| at <= Utc::now()) {
        wake_worker();
    }

    let mut warning = None;
    match hosts::push(ctx, &client, &mut proxy).await {
        Ok(_) => {}
        Err(err) if is_rejection(&err) => {
            if let Some(id) = uploaded {
                hosts::execute_or_queue(ctx, Some(&client), CleanupJob::Certificate { id }).await;
            }
            return Err(upstream(err));
        }
        Err(err) => {
            warning = Some(format!(
                "Saved, but the proxy manager could not be reached ({}). The change is applied on the next sync.",
                crate::npm::readable_error(&err)
            ));
        }
    }

    proxy.save(ctx.db()).await?;

    if let Some(id) = replaced {
        hosts::execute_or_queue(ctx, Some(&client), CleanupJob::Certificate { id }).await;
    }

    Ok((proxy, warning))
}

pub async fn set_enabled(
    ctx: &Ctx,
    mut proxy: Proxy,
    enabled: bool,
) -> Result<(Proxy, Option<String>), anyhow::Error> {
    let client = ctx.client()?;
    let was_enabled = proxy.enabled;
    proxy.enabled = enabled;

    let re_enabled = !was_enabled && proxy.enabled;
    if re_enabled && proxy.allocation_uuid.is_some() {
        if proxy.certificate_mode == CertificateMode::Letsencrypt && proxy.certificate_id().is_none() {
            proxy.issue_attempts = 0;
            proxy.schedule_now(ProxyStatus::Issuing, None);
            wake_worker();
        } else if proxy.next_attempt.is_some_and(|at| at <= Utc::now()) {
            wake_worker();
        }
    }

    let mut warning = None;
    match hosts::push(ctx, &client, &mut proxy).await {
        Ok(_) => {}
        Err(err) if is_rejection(&err) => return Err(upstream(err)),
        Err(err) => {
            warning = Some(format!(
                "Saved, but the proxy manager could not be reached ({}). The change is applied on the next sync.",
                crate::npm::readable_error(&err)
            ));
        }
    }

    proxy.save(ctx.db()).await?;
    Ok((proxy, warning))
}

pub async fn delete(ctx: &Ctx, proxy: &Proxy) -> Result<(), anyhow::Error> {
    hosts::remove_remote(ctx, proxy).await;
    proxy.delete(ctx.db()).await?;
    Ok(())
}

/// Minimum time between user triggered retries.
pub const RETRY_COOLDOWN_MINUTES: i64 = 10;

pub async fn retry(ctx: &Ctx, mut proxy: Proxy, enforce_cooldown: bool) -> Result<Proxy, anyhow::Error> {
    if !proxy.enabled {
        return Err(invalid("enable this proxy before retrying it"));
    }
    if proxy.status == ProxyStatus::Live {
        return Err(invalid("this proxy is already live"));
    }
    if proxy.allocation_uuid.is_none() {
        return Err(invalid("choose a port for this proxy first"));
    }
    if proxy.certificate_mode == CertificateMode::Custom {
        if proxy.certificate_id().is_none() {
            return Err(invalid(
                "the uploaded certificate is missing - edit the proxy to upload a new certificate",
            ));
        }
        if proxy.certificate_expires.is_some_and(|at| at <= Utc::now()) {
            return Err(invalid(
                "the uploaded certificate has expired - edit the proxy to upload a renewed certificate",
            ));
        }
    }
    if enforce_cooldown
        && let Some(last) = proxy.last_attempt
    {
        let wait = last + chrono::Duration::minutes(RETRY_COOLDOWN_MINUTES) - Utc::now();
        if wait > chrono::Duration::zero() {
            return Err(invalid(format!(
                "please wait {} more minute(s) before retrying",
                wait.num_minutes() + 1
            )));
        }
    }

    proxy.issue_attempts = 0;
    proxy.schedule_now(ProxyStatus::Issuing, None);
    proxy.save(ctx.db()).await?;
    wake_worker();
    Ok(proxy)
}

/// Checks whether a proxy is eligible for an explicit Let's Encrypt renewal.
pub fn check_renew_eligibility(
    proxy: &Proxy,
    allow_letsencrypt: bool,
) -> Result<(), &'static str> {
    if !proxy.enabled {
        return Err("enable this proxy before renewing its certificate");
    }
    if proxy.allocation_uuid.is_none() {
        return Err("choose a port for this proxy first");
    }
    if proxy.certificate_mode != CertificateMode::Letsencrypt {
        return Err("only Let's Encrypt certificates can be renewed automatically");
    }
    if !allow_letsencrypt {
        return Err("let's encrypt certificates are disabled");
    }
    if proxy.certificate_id().is_none() {
        return Err("this proxy does not have a certificate yet — use retry instead");
    }
    if !proxy.certificate_owned {
        return Err("this proxy uses a shared certificate managed outside this proxy");
    }
    Ok(())
}

/// Schedules an immediate Let's Encrypt renewal via the worker, respecting the
/// shared Let's Encrypt issuance rate-limit ledger.
pub async fn renew(ctx: &Ctx, mut proxy: Proxy) -> Result<Proxy, anyhow::Error> {
    check_renew_eligibility(&proxy, ctx.settings.allow_letsencrypt).map_err(invalid)?;

    let now = Utc::now();
    let (hour, week) = Issuance::windows(ctx.db(), &proxy.domain).await?;
    if let Some(at) = backoff::rate_limit_next_attempt(
        now,
        &hour,
        &week,
        backoff::MAX_ISSUANCES_PER_HOUR,
        backoff::MAX_ISSUANCES_PER_DOMAIN_PER_WEEK,
    ) {
        return Err(user_error(
            format!(
                "Let's Encrypt rate-limit reached — next renewal attempt allowed at {}",
                at.format("%Y-%m-%d %H:%M UTC")
            ),
            StatusCode::TOO_MANY_REQUESTS,
        ));
    }

    proxy.issue_attempts = 0;
    proxy.schedule_now(
        ProxyStatus::Issuing,
        Some(certificates::RENEWAL_REQUESTED_MESSAGE.to_string()),
    );
    proxy.save(ctx.db()).await?;
    wake_worker();
    Ok(proxy)
}

/// Whether a proxy should be reset by the admin bulk retry-failed action.
pub fn is_bulk_retry_eligible(proxy: &Proxy, now: DateTime<Utc>) -> bool {
    if !proxy.enabled {
        return false;
    }
    if !matches!(proxy.status, ProxyStatus::Failed | ProxyStatus::PendingDns) {
        return false;
    }
    if proxy.allocation_uuid.is_none() {
        return false;
    }
    if proxy.certificate_mode == CertificateMode::Custom
        && (proxy.certificate_id().is_none()
            || proxy.certificate_expires.is_some_and(|at| at <= now))
    {
        return false;
    }
    true
}

/// Resets all eligible enabled failed/pending proxies for immediate retry.
pub async fn retry_all_failed(ctx: &Ctx) -> Result<usize, anyhow::Error> {
    let now = Utc::now();
    let candidates = Proxy::all_retryable_candidates(ctx.db()).await?;
    let mut retried = 0usize;

    for mut proxy in candidates {
        if !is_bulk_retry_eligible(&proxy, now) {
            continue;
        }
        proxy.issue_attempts = 0;
        proxy.schedule_now(ProxyStatus::Issuing, None);
        proxy.save(ctx.db()).await?;
        retried += 1;
    }

    if retried > 0 {
        wake_worker();
    }

    Ok(retried)
}

// --- panel events ---

pub async fn on_server_deleted(ctx: &Ctx, server_uuid: Uuid) -> Result<(), anyhow::Error> {
    for proxy in Proxy::all_by_server_uuid(ctx.db(), server_uuid).await? {
        hosts::remove_remote(ctx, &proxy).await;
    }
    Ok(())
}

pub async fn on_allocation_deleted(ctx: &Ctx, allocation_uuid: Uuid) -> Result<(), anyhow::Error> {
    let client = ctx.client().ok();
    for mut proxy in Proxy::all_by_allocation_uuid(ctx.db(), allocation_uuid).await? {
        proxy.allocation_uuid = None;
        proxy.next_attempt = None;
        proxy.set_status(ProxyStatus::Failed, Some(ALLOCATION_REMOVED.to_string()));
        if let Some(client) = &client
            && let Err(err) = hosts::push(ctx, client, &mut proxy).await
        {
            tracing::warn!(proxy = %proxy.uuid, "failed to disable proxy host: {err:?}");
        }
        proxy.save(ctx.db()).await?;
    }
    Ok(())
}

pub async fn on_server_transferred(ctx: &Ctx, server_uuid: Uuid) -> Result<(), anyhow::Error> {
    let client = ctx.client()?;
    for mut proxy in Proxy::all_by_server_uuid(ctx.db(), server_uuid).await? {
        if proxy.allocation_uuid.is_none() {
            continue;
        }
        match hosts::push(ctx, &client, &mut proxy).await {
            Ok(_) => proxy.save_state(ctx.db()).await?,
            Err(err) => {
                tracing::warn!(proxy = %proxy.uuid, "failed to update forward target after transfer: {err:?}")
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proxy() -> Proxy {
        Proxy {
            uuid: Uuid::new_v4(),
            server_uuid: Uuid::new_v4(),
            allocation_uuid: Some(Uuid::new_v4()),
            domain: "play.example.com".into(),
            managed_domain_uuid: None,
            managed_name: None,
            managed_dns_records: Json(Vec::new()),
            forward_scheme: "http".into(),
            flags: ProxyFlags {
                websockets: true,
                caching: false,
                http2: true,
                hsts: false,
                hsts_subdomains: false,
                force_https: true,
                block_exploits: true,
            },
            advanced_config: String::new(),
            certificate_mode: CertificateMode::Letsencrypt,
            enabled: true,
            status: ProxyStatus::Live,
            status_message: None,
            npm_proxy_host_id: Some(1),
            npm_certificate_id: Some(10),
            certificate_owned: true,
            certificate_expires: Some(Utc::now() + chrono::Duration::days(10)),
            issue_attempts: 0,
            last_attempt: None,
            next_attempt: None,
            last_synced: None,
            created: Utc::now(),
        }
    }

    #[test]
    fn renew_eligibility_checks_all_preconditions() {
        let base = sample_proxy();
        assert!(check_renew_eligibility(&base, true).is_ok());
        assert!(check_renew_eligibility(&base, false).is_err());

        let mut disabled = base.clone();
        disabled.enabled = false;
        assert!(check_renew_eligibility(&disabled, true).is_err());

        let mut no_port = base.clone();
        no_port.allocation_uuid = None;
        assert!(check_renew_eligibility(&no_port, true).is_err());

        let mut custom = base.clone();
        custom.certificate_mode = CertificateMode::Custom;
        assert!(check_renew_eligibility(&custom, true).is_err());

        let mut http = base.clone();
        http.certificate_mode = CertificateMode::Http;
        assert!(check_renew_eligibility(&http, true).is_err());

        let mut no_cert = base.clone();
        no_cert.npm_certificate_id = None;
        assert!(check_renew_eligibility(&no_cert, true).is_err());

        let mut shared_cert = base;
        shared_cert.certificate_owned = false;
        assert!(check_renew_eligibility(&shared_cert, true).is_err());
    }

    #[test]
    fn bulk_retry_eligibility_filters_accurately() {
        let now = Utc::now();
        let mut failed_le = sample_proxy();
        failed_le.status = ProxyStatus::Failed;
        assert!(is_bulk_retry_eligible(&failed_le, now));

        let mut pending_dns = sample_proxy();
        pending_dns.status = ProxyStatus::PendingDns;
        assert!(is_bulk_retry_eligible(&pending_dns, now));

        // Live and Issuing proxies are not reset by bulk retry-failed
        let live = sample_proxy();
        assert!(!is_bulk_retry_eligible(&live, now));

        let mut issuing = sample_proxy();
        issuing.status = ProxyStatus::Issuing;
        assert!(!is_bulk_retry_eligible(&issuing, now));

        // Disabled or port-less proxies are skipped
        let mut disabled = failed_le.clone();
        disabled.enabled = false;
        assert!(!is_bulk_retry_eligible(&disabled, now));

        let mut no_alloc = failed_le.clone();
        no_alloc.allocation_uuid = None;
        assert!(!is_bulk_retry_eligible(&no_alloc, now));

        // Custom cert proxies with missing or expired cert cannot be auto-retried
        let mut custom_expired = failed_le.clone();
        custom_expired.certificate_mode = CertificateMode::Custom;
        custom_expired.certificate_expires = Some(now - chrono::Duration::days(1));
        assert!(!is_bulk_retry_eligible(&custom_expired, now));

        let mut custom_missing = failed_le.clone();
        custom_missing.certificate_mode = CertificateMode::Custom;
        custom_missing.npm_certificate_id = None;
        assert!(!is_bulk_retry_eligible(&custom_missing, now));

        // Custom cert proxy with valid cert that failed due to transient NPM error IS retryable
        let mut custom_valid = failed_le;
        custom_valid.certificate_mode = CertificateMode::Custom;
        custom_valid.certificate_expires = Some(now + chrono::Duration::days(30));
        assert!(is_bulk_retry_eligible(&custom_valid, now));
    }
}
