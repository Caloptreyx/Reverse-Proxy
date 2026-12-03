use super::State;
use utoipa_axum::{router::OpenApiRouter, routes};

mod list {
    use crate::{
        db::{ApiAdminProxy, JoinedProxy, Proxy, ProxyStatusFilter},
        service,
    };
    use axum::extract::Query;
    use serde::{Deserialize, Serialize};
    use shared::{
        ApiError, GetState,
        models::{Pagination, PaginationParamsWithSearch, user::GetPermissionManager},
        response::{ApiResponse, ApiResponseResult},
    };
    use utoipa::ToSchema;

    /// Separate from the pagination params: `serde(flatten)` breaks
    /// number parsing in query strings.
    #[derive(ToSchema, Deserialize)]
    pub struct Filter {
        status: Option<ProxyStatusFilter>,
    }

    #[derive(ToSchema, Serialize)]
    struct Response {
        #[schema(inline)]
        proxies: Pagination<ApiAdminProxy>,
        /// Enabled proxies that are not live.
        failing: i64,
        certificate_warning_days: u32,
    }

    #[utoipa::path(get, path = "/", responses(
        (status = OK, body = inline(Response)),
        (status = BAD_REQUEST, body = ApiError),
        (status = UNAUTHORIZED, body = ApiError),
    ), params(
        ("page" = i64, Query, description = "The page number", example = "1"),
        ("per_page" = i64, Query, description = "The number of items per page", example = "10"),
        ("search" = Option<String>, Query, description = "Search by domain, server or owner"),
        ("status" = Option<ProxyStatusFilter>, Query, description = "Filter by status or `disabled`"),
    ))]
    pub async fn route(
        state: GetState,
        permissions: GetPermissionManager,
        Query(pagination): Query<PaginationParamsWithSearch>,
        Query(filter): Query<Filter>,
    ) -> ApiResponseResult {
        if let Some(response) = crate::routes::validation_error(&pagination) {
            return response.ok();
        }
        permissions.has_admin_permission("proxies.read")?;

        let settings = service::current_settings(&state).await?;

        ApiResponse::new_serialized(Response {
            proxies: JoinedProxy::all_with_pagination(
                &state.database,
                pagination.page,
                pagination.per_page,
                pagination.search.as_deref(),
                filter.status,
            )
            .await?,
            failing: Proxy::count_failing(&state.database).await?,
            certificate_warning_days: settings.certificate_warning_days,
        })
        .ok()
    }
}

mod retry {
    use crate::{
        db::Proxy,
        service::{Ctx, lifecycle},
    };
    use axum::extract::Path;
    use serde::Serialize;
    use shared::{
        ApiError, GetState,
        models::{admin_activity::GetAdminActivityLogger, user::GetPermissionManager},
        response::{ApiResponse, ApiResponseResult},
    };
    use utoipa::ToSchema;

    #[derive(ToSchema, Serialize)]
    struct Response {}

    #[utoipa::path(post, path = "/{proxy}/retry", responses(
        (status = OK, body = inline(Response)),
        (status = BAD_REQUEST, body = ApiError),
        (status = NOT_FOUND, body = ApiError),
    ), params(("proxy" = uuid::Uuid, description = "The proxy ID")))]
    pub async fn route(
        state: GetState,
        permissions: GetPermissionManager,
        activity_logger: GetAdminActivityLogger,
        Path(proxy): Path<uuid::Uuid>,
    ) -> ApiResponseResult {
        permissions.has_admin_permission("proxies.manage")?;

        let proxy = Proxy::by_uuid(&state.database, proxy)
            .await?
            .ok_or_else(|| crate::routes::not_found("proxy"))?;
        let proxy = lifecycle::retry(&Ctx::load(&state).await?, proxy, false).await?;

        activity_logger
            .log(
                "settings:extensions:reverse-proxy.retry",
                serde_json::json!({ "uuid": proxy.uuid, "domain": proxy.domain }),
            )
            .await;

        ApiResponse::new_serialized(Response {}).ok()
    }
}

mod delete {
    use crate::{
        db::Proxy,
        service::{Ctx, lifecycle},
    };
    use axum::extract::Path;
    use serde::Serialize;
    use shared::{
        ApiError, GetState,
        models::{admin_activity::GetAdminActivityLogger, user::GetPermissionManager},
        response::{ApiResponse, ApiResponseResult},
    };
    use utoipa::ToSchema;

    #[derive(ToSchema, Serialize)]
    struct Response {}

    #[utoipa::path(delete, path = "/{proxy}", responses(
        (status = OK, body = inline(Response)),
        (status = NOT_FOUND, body = ApiError),
    ), params(("proxy" = uuid::Uuid, description = "The proxy ID")))]
    pub async fn route(
        state: GetState,
        permissions: GetPermissionManager,
        activity_logger: GetAdminActivityLogger,
        Path(proxy): Path<uuid::Uuid>,
    ) -> ApiResponseResult {
        permissions.has_admin_permission("proxies.manage")?;

        let proxy = Proxy::by_uuid(&state.database, proxy)
            .await?
            .ok_or_else(|| crate::routes::not_found("proxy"))?;
        lifecycle::delete(&Ctx::load(&state).await?, &proxy).await?;

        activity_logger
            .log(
                "settings:extensions:reverse-proxy.delete",
                serde_json::json!({
                    "uuid": proxy.uuid,
                    "domain": proxy.domain,
                    "server_uuid": proxy.server_uuid,
                }),
            )
            .await;

        ApiResponse::new_serialized(Response {}).ok()
    }
}

mod toggle {
    use crate::{
        db::{ApiAdminProxy, JoinedProxy, Proxy},
        service::{Ctx, lifecycle},
    };
    use axum::extract::Path;
    use serde::{Deserialize, Serialize};
    use shared::{
        ApiError, GetState,
        models::{admin_activity::GetAdminActivityLogger, user::GetPermissionManager},
        response::{ApiResponse, ApiResponseResult},
    };
    use utoipa::ToSchema;

    #[derive(ToSchema, Deserialize, Default)]
    pub struct Payload {
        enabled: Option<bool>,
    }

    #[derive(ToSchema, Serialize)]
    struct Response {
        proxy: ApiAdminProxy,
        #[serde(skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
    }

    #[utoipa::path(patch, path = "/{proxy}/toggle", responses(
        (status = OK, body = inline(Response)),
        (status = BAD_REQUEST, body = ApiError),
        (status = NOT_FOUND, body = ApiError),
    ), params(("proxy" = uuid::Uuid, description = "The proxy ID")), request_body = inline(Payload))]
    pub async fn route(
        state: GetState,
        permissions: GetPermissionManager,
        activity_logger: GetAdminActivityLogger,
        Path(proxy): Path<uuid::Uuid>,
        shared::Payload(data): shared::Payload<Payload>,
    ) -> ApiResponseResult {
        permissions.has_admin_permission("proxies.manage")?;

        let proxy = Proxy::by_uuid(&state.database, proxy)
            .await?
            .ok_or_else(|| crate::routes::not_found("proxy"))?;
        let target_enabled = data.enabled.unwrap_or(!proxy.enabled);
        let (proxy, warning) =
            lifecycle::set_enabled(&Ctx::load(&state).await?, proxy, target_enabled).await?;

        activity_logger
            .log(
                "settings:extensions:reverse-proxy.toggle",
                serde_json::json!({
                    "uuid": proxy.uuid,
                    "domain": proxy.domain,
                    "enabled": proxy.enabled,
                }),
            )
            .await;

        let api_proxy = JoinedProxy::by_uuid_write(&state.database, proxy.uuid)
            .await?
            .map(JoinedProxy::into_admin_api)
            .ok_or_else(|| crate::routes::not_found("proxy"))?;

        ApiResponse::new_serialized(Response {
            proxy: api_proxy,
            warning,
        })
        .ok()
    }
}

mod renew {
    use crate::{
        db::Proxy,
        service::{Ctx, lifecycle},
    };
    use axum::extract::Path;
    use serde::Serialize;
    use shared::{
        ApiError, GetState,
        models::{admin_activity::GetAdminActivityLogger, user::GetPermissionManager},
        response::{ApiResponse, ApiResponseResult},
    };
    use utoipa::ToSchema;

    #[derive(ToSchema, Serialize)]
    struct Response {}

    #[utoipa::path(post, path = "/{proxy}/renew", responses(
        (status = OK, body = inline(Response)),
        (status = BAD_REQUEST, body = ApiError),
        (status = NOT_FOUND, body = ApiError),
        (status = TOO_MANY_REQUESTS, body = ApiError),
    ), params(("proxy" = uuid::Uuid, description = "The proxy ID")))]
    pub async fn route(
        state: GetState,
        permissions: GetPermissionManager,
        activity_logger: GetAdminActivityLogger,
        Path(proxy): Path<uuid::Uuid>,
    ) -> ApiResponseResult {
        permissions.has_admin_permission("proxies.manage")?;

        let proxy = Proxy::by_uuid(&state.database, proxy)
            .await?
            .ok_or_else(|| crate::routes::not_found("proxy"))?;
        let proxy = lifecycle::renew(&Ctx::load(&state).await?, proxy).await?;

        activity_logger
            .log(
                "settings:extensions:reverse-proxy.renew",
                serde_json::json!({ "uuid": proxy.uuid, "domain": proxy.domain }),
            )
            .await;

        ApiResponse::new_serialized(Response {}).ok()
    }
}

mod retry_failed {
    use crate::service::{Ctx, lifecycle};
    use serde::Serialize;
    use shared::{
        ApiError, GetState,
        models::{admin_activity::GetAdminActivityLogger, user::GetPermissionManager},
        response::{ApiResponse, ApiResponseResult},
    };
    use utoipa::ToSchema;

    #[derive(ToSchema, Serialize)]
    struct Response {
        retried: usize,
    }

    #[utoipa::path(post, path = "/retry-failed", responses(
        (status = OK, body = inline(Response)),
        (status = UNAUTHORIZED, body = ApiError),
    ))]
    pub async fn route(
        state: GetState,
        permissions: GetPermissionManager,
        activity_logger: GetAdminActivityLogger,
    ) -> ApiResponseResult {
        permissions.has_admin_permission("proxies.manage")?;

        let retried = lifecycle::retry_all_failed(&Ctx::load(&state).await?).await?;

        activity_logger
            .log(
                "settings:extensions:reverse-proxy.retry-failed",
                serde_json::json!({ "retried": retried }),
            )
            .await;

        ApiResponse::new_serialized(Response { retried }).ok()
    }
}

pub fn router(state: &State) -> OpenApiRouter<State> {
    OpenApiRouter::new()
        .routes(routes!(list::route))
        .routes(routes!(retry_failed::route))
        .routes(routes!(retry::route))
        .routes(routes!(toggle::route))
        .routes(routes!(renew::route))
        .routes(routes!(delete::route))
        .with_state(state.clone())
}
