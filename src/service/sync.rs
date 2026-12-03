//! The periodic sync: reconcile (fixing when enabled), certificate expiry
//! tracking/renewal and nginx health.
use super::{Ctx, certificates, reconcile};
use crate::db::{Issuance, Proxy, ProxyStatus};
use chrono::Utc;
use std::{collections::HashMap, time::Duration};

pub async fn run(state: &shared::State) -> Result<(), anyhow::Error> {
    let ctx = Ctx::load(state).await?;
    let interval = ctx.settings.sync_interval();

    let result = if ctx.settings.sync_enabled && ctx.is_configured() {
        pass(&ctx).await
    } else {
        Ok(())
    };

    tokio::time::sleep(if ctx.settings.sync_enabled {
        interval
    } else {
        Duration::from_secs(60)
    })
    .await;
    result
}

pub async fn pass(ctx: &Ctx) -> Result<(), anyhow::Error> {
    let client = ctx.client()?;
    let snapshot = reconcile::snapshot(ctx, &client).await?;

    let mut fixed_any = false;
    for item in &snapshot.items {
        match reconcile::fix(ctx, &client, &item.id).await {
            Ok(()) => fixed_any = true,
            Err(err) => {
                tracing::warn!(item = %item.id, "automatic reconcile failed: {err:?}");
            }
        }
    }

    // Refresh hosts after reconcile fixes so repaired hosts aren't evaluated
    // against stale pre-fix nginx_error state.
    let fresh_hosts = if fixed_any {
        client.proxy_hosts().await?
    } else {
        snapshot.hosts
    };

    let certificates: HashMap<i64, _> = snapshot
        .certificates
        .iter()
        .map(|certificate| (certificate.id, certificate))
        .collect();
    let hosts: HashMap<i64, _> = fresh_hosts.iter().map(|host| (host.id, host)).collect();

    for proxy_row in Proxy::all(ctx.db()).await? {
        let Some(mut proxy) = Proxy::by_uuid_write(ctx.db(), proxy_row.uuid).await? else {
            continue;
        };

        // Intentionally disabled proxies stay paused: skip renewals and
        // nginx_online health checks until re-enabled.
        if !proxy.enabled {
            if let Err(err) = Proxy::touch_synced(ctx.db(), proxy.uuid).await {
                tracing::warn!(proxy = %proxy.uuid, "failed to update last_synced: {err:?}");
            }
            continue;
        }

        let before = (
            proxy.status,
            proxy.status_message.clone(),
            proxy.npm_certificate_id,
            proxy.certificate_owned,
            proxy.certificate_expires,
            proxy.next_attempt,
            proxy.certificate_mode,
        );

        if let Some(certificate) = proxy.certificate_id().and_then(|id| certificates.get(&id)) {
            certificates::refresh_expiry(ctx, &client, &mut proxy, certificate).await;
        }

        if proxy.status == ProxyStatus::Live
            && let Some(reason) = proxy
                .host_id()
                .and_then(|id| hosts.get(&id))
                .and_then(|host| host.nginx_error())
        {
            proxy.set_status(ProxyStatus::Failed, Some(reason));
            proxy.next_attempt = Some(Utc::now() + chrono::Duration::minutes(5));
        }

        let after = (
            proxy.status,
            proxy.status_message.clone(),
            proxy.npm_certificate_id,
            proxy.certificate_owned,
            proxy.certificate_expires,
            proxy.next_attempt,
            proxy.certificate_mode,
        );

        if after == before {
            if let Err(err) = Proxy::touch_synced(ctx.db(), proxy.uuid).await {
                tracing::warn!(proxy = %proxy.uuid, "failed to update last_synced: {err:?}");
            }
            continue;
        }

        // Re-check right before writing so a concurrent worker or user update
        // that ran while sync was talking to NPM isn't clobbered.
        let Some(current) = Proxy::by_uuid_write(ctx.db(), proxy.uuid).await? else {
            continue;
        };
        if (
            current.status,
            current.status_message.as_ref(),
            current.npm_certificate_id,
            current.certificate_owned,
            current.certificate_mode,
        ) != (before.0, before.1.as_ref(), before.2, before.3, before.6)
        {
            if let Err(err) = Proxy::touch_synced(ctx.db(), proxy.uuid).await {
                tracing::warn!(proxy = %proxy.uuid, "failed to update last_synced: {err:?}");
            }
            continue;
        }

        proxy.last_synced = Some(Utc::now());
        if let Err(err) = proxy.save_state(ctx.db()).await {
            tracing::warn!(proxy = %proxy.uuid, "failed to save proxy during sync: {err:?}");
        }
    }

    Issuance::prune(ctx.db()).await?;
    Ok(())
}
