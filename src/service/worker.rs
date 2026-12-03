//! The issuance worker: processes due proxies one at a time (certbot can't
//! run concurrently) and drains the remote cleanup queue.
use super::{Ctx, certificates, hosts, wait_for_work};
use crate::{
    db::{CertificateMode, CleanupJob, CleanupTask, Proxy, ProxyStatus},
    npm::{NpmClient, readable_error},
    rules::backoff,
};
use chrono::Utc;
use std::time::Duration;

/// Retry delay after the proxy manager was unreachable or rejected a push.
const PUSH_RETRY: chrono::Duration = chrono::Duration::minutes(5);

enum StepOutcome {
    Save,
    Abort,
}

pub async fn run(state: &shared::State) -> Result<(), anyhow::Error> {
    let result = pass(state).await;
    wait_for_work(Duration::from_secs(15)).await;
    result
}

async fn pass(state: &shared::State) -> Result<(), anyhow::Error> {
    let ctx = Ctx::load(state).await?;
    let client = ctx.client().ok();

    if let Some(client) = &client {
        for due in Proxy::due(ctx.db()).await? {
            process(&ctx, client, due.uuid).await;
        }
    }
    drain_cleanup(&ctx, client.as_ref()).await;
    Ok(())
}

async fn process(ctx: &Ctx, client: &NpmClient, uuid: uuid::Uuid) {
    // re-read from primary: a route may have changed, disabled or deleted the proxy meanwhile
    let mut proxy = match Proxy::by_uuid_write(ctx.db(), uuid).await {
        Ok(Some(proxy))
            if proxy.enabled && proxy.next_attempt.is_some_and(|at| at <= Utc::now()) =>
        {
            proxy
        }
        Ok(_) => return,
        Err(err) => {
            tracing::warn!(proxy = %uuid, "failed to load proxy: {err:?}");
            return;
        }
    };
    proxy.next_attempt = None;

    match step(ctx, client, &mut proxy).await {
        Ok(StepOutcome::Abort) => return,
        Ok(StepOutcome::Save) => {}
        Err(err) => {
            proxy.set_status(ProxyStatus::Failed, Some(readable_error(&err)));
            proxy.next_attempt = Some(Utc::now() + PUSH_RETRY);
        }
    }

    if let Err(err) = proxy.save_state(ctx.db()).await {
        tracing::error!(proxy = %uuid, "failed to save proxy: {err:?}");
    }
}

async fn step(
    ctx: &Ctx,
    client: &NpmClient,
    proxy: &mut Proxy,
) -> Result<StepOutcome, anyhow::Error> {
    if proxy.allocation_uuid.is_none() {
        hosts::push(ctx, client, proxy).await?;
        return Ok(StepOutcome::Save);
    }

    let mut host = hosts::push(ctx, client, proxy).await?;
    let initial_cert_id = proxy.npm_certificate_id;

    if let Some(cert_id) = proxy.certificate_id() {
        match proxy.certificate_mode {
            CertificateMode::Letsencrypt => match client.certificate(cert_id).await? {
                None => {
                    // Certificate was removed on NPM — detach and re-issue below.
                    proxy.detach_certificate();
                }
                Some(certificate) => {
                    proxy.certificate_expires = certificate.expires_at();
                    let now = Utc::now();
                    let force_renew = proxy.status_message.as_deref()
                        == Some(certificates::RENEWAL_REQUESTED_MESSAGE);
                    let state = certificates::expiry_state(
                        proxy.certificate_expires,
                        now,
                        ctx.settings.warning_window(),
                    );
                    if matches!(state, certificates::ExpiryState::Valid) && !force_renew {
                        proxy.set_status(ProxyStatus::Live, None);
                    } else if certificate.is_letsencrypt()
                        && proxy.certificate_owned
                        && ctx.settings.allow_letsencrypt
                    {
                        let renewed = certificates::renew(ctx, client, proxy, certificate.id).await;
                        // Reload full row after potentially slow renewal to avoid clobbering concurrent edits.
                        let fresh = Proxy::by_uuid_write(ctx.db(), proxy.uuid).await?;
                        if !matches!(
                            fresh,
                            Some(ref f)
                                if f.certificate_mode == CertificateMode::Letsencrypt
                                    && f.certificate_id() == Some(cert_id)
                        ) {
                            return Ok(StepOutcome::Abort);
                        }
                        if let Some(fresh) = fresh {
                            proxy.enabled = fresh.enabled;
                        }
                        if renewed {
                            proxy.issue_attempts = 0;
                            proxy.set_status(ProxyStatus::Live, None);
                        } else {
                            match certificates::expiry_state(
                                proxy.certificate_expires,
                                Utc::now(),
                                ctx.settings.warning_window(),
                            ) {
                                certificates::ExpiryState::Expired(at) => {
                                    proxy.issue_attempts += 1;
                                    proxy.set_status(
                                        ProxyStatus::Failed,
                                        Some(format!(
                                            "The certificate expired on {} and automatic renewal failed",
                                            at.format("%Y-%m-%d")
                                        )),
                                    );
                                    proxy.next_attempt =
                                        backoff::backoff_after_failure(proxy.issue_attempts)
                                            .map(|delay| Utc::now() + delay);
                                }
                                certificates::ExpiryState::Expiring(at) => {
                                    proxy.set_status(
                                        ProxyStatus::Live,
                                        Some(format!(
                                            "The certificate expires on {}",
                                            at.format("%Y-%m-%d")
                                        )),
                                    );
                                }
                                certificates::ExpiryState::Valid => {
                                    proxy.set_status(
                                        ProxyStatus::Live,
                                        force_renew.then(|| {
                                            "Certificate renewal failed — existing certificate is still valid."
                                                .to_string()
                                        }),
                                    );
                                }
                            }
                        }
                    } else if !proxy.certificate_owned
                        && ctx.settings.allow_letsencrypt
                        && matches!(state, certificates::ExpiryState::Expired(_))
                    {
                        // Reused certificate expired — detach and issue/reuse a fresh one below.
                        proxy.detach_certificate();
                    } else {
                        match state {
                            certificates::ExpiryState::Expired(at) => {
                                proxy.set_status(
                                    ProxyStatus::Failed,
                                    Some(format!(
                                        "The certificate expired on {}",
                                        at.format("%Y-%m-%d")
                                    )),
                                );
                            }
                            certificates::ExpiryState::Expiring(at) => {
                                proxy.set_status(
                                    ProxyStatus::Live,
                                    Some(format!(
                                        "The certificate expires on {}",
                                        at.format("%Y-%m-%d")
                                    )),
                                );
                            }
                            certificates::ExpiryState::Valid => {
                                proxy.set_status(ProxyStatus::Live, None);
                            }
                        }
                    }
                }
            },
            CertificateMode::Custom => {
                if let Some(at) = proxy.certificate_expires.filter(|at| *at <= Utc::now()) {
                    proxy.set_status(
                        ProxyStatus::Failed,
                        Some(format!(
                            "The certificate expired on {} - upload a new one",
                            at.format("%Y-%m-%d")
                        )),
                    );
                } else {
                    proxy.set_status(ProxyStatus::Live, None);
                }
            }
            CertificateMode::Http => proxy.set_status(ProxyStatus::Live, None),
        }
    }

    if proxy.certificate_id().is_none() {
        match proxy.certificate_mode {
            CertificateMode::Letsencrypt if ctx.settings.allow_letsencrypt => {
                certificates::issue(ctx, client, proxy).await?;
                let issued_owned_cert = proxy
                    .certificate_owned
                    .then(|| proxy.certificate_id())
                    .flatten();

                // Issuance can take minutes — reload the full row from primary and
                // abort without clobbering if deleted or changed concurrently.
                let fresh = Proxy::by_uuid_write(ctx.db(), proxy.uuid).await?;
                let aborted = match &fresh {
                    None => true,
                    Some(fresh) => {
                        fresh.certificate_mode != CertificateMode::Letsencrypt
                            || fresh.npm_certificate_id != initial_cert_id
                    }
                };
                if aborted {
                    if let Some(id) = issued_owned_cert {
                        hosts::execute_or_queue(
                            ctx,
                            Some(client),
                            CleanupJob::Certificate { id },
                        )
                        .await;
                    }
                    return Ok(StepOutcome::Abort);
                }

                let fresh = fresh.expect("checked above");
                proxy.allocation_uuid = fresh.allocation_uuid;
                proxy.forward_scheme = fresh.forward_scheme;
                proxy.flags = fresh.flags;
                proxy.advanced_config = fresh.advanced_config;
                proxy.certificate_mode = fresh.certificate_mode;
                proxy.enabled = fresh.enabled;
                if fresh.npm_proxy_host_id.is_some() {
                    proxy.npm_proxy_host_id = fresh.npm_proxy_host_id;
                }

                if proxy.allocation_uuid.is_none() {
                    proxy.status = fresh.status;
                    proxy.status_message = fresh.status_message;
                    proxy.next_attempt = None;
                    hosts::push(ctx, client, proxy).await?;
                    return Ok(StepOutcome::Save);
                }

                if proxy.certificate_id().is_some() || initial_cert_id.is_some() {
                    host = hosts::push(ctx, client, proxy).await?;
                }
            }
            CertificateMode::Letsencrypt => proxy.set_status(
                ProxyStatus::Failed,
                Some(
                    "Let's Encrypt certificates are disabled - choose another certificate option."
                        .into(),
                ),
            ),
            CertificateMode::Custom => proxy.set_status(
                ProxyStatus::Failed,
                Some("The certificate is missing - upload a new one.".into()),
            ),
            CertificateMode::Http => proxy.set_status(ProxyStatus::Live, None),
        }
    }

    if proxy.status == ProxyStatus::Live
        && let Some(reason) = host.as_ref().and_then(|host| host.nginx_error())
    {
        proxy.set_status(ProxyStatus::Failed, Some(reason));
        proxy.next_attempt = Some(Utc::now() + PUSH_RETRY);
    }

    Ok(StepOutcome::Save)
}

pub async fn drain_cleanup(ctx: &Ctx, client: Option<&NpmClient>) {
    let tasks = match CleanupTask::pending(ctx.db()).await {
        Ok(tasks) => tasks,
        Err(err) => {
            tracing::warn!("failed to load cleanup tasks: {err:?}");
            return;
        }
    };

    for task in tasks {
        let result = match task.job() {
            Some(job) => hosts::execute(ctx, client, &job).await,
            None => Err(anyhow::anyhow!("unreadable cleanup task")),
        };
        let saved = match result {
            Ok(()) => task.delete(ctx.db()).await,
            Err(err) => task.fail(ctx.db(), &readable_error(&err)).await,
        };
        if let Err(err) = saved {
            tracing::warn!(task = %task.uuid, "failed to update cleanup task: {err:?}");
        }
    }
}
