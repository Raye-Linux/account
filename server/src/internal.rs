//! Internal lab-only routes for trusted Raye services (rayelinux.com).
//!
//! Protected by two independent locks:
//!   1. Direct socket peer IP (from ConnectInfo, NEVER CF-Connecting-IP) must
//!      be in `config.internal_ips` (default: loopback + prod-01 192.168.8.201).
//!   2. `Authorization: Bearer <token>` compared in constant time against
//!      `RAYE_ACCOUNT_INTERNAL_TOKEN` (at least 32 bytes; unset -> 404).
//!
//! Nothing here returns account names, hashes, or secrets.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use raye_account_common::ct_eq;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::oauth::normalize_email;
use crate::tokens::limit_key;
use crate::Shared;

fn peer_allowed(app: &Shared, peer: IpAddr) -> bool {
    let norm = limit_key(peer);
    app.config.internal_ips.iter().any(|allowed| limit_key(*allowed) == norm)
}

fn authorized(app: &Shared, peer: IpAddr, headers: &HeaderMap) -> bool {
    let Some(secret) = app.config.internal_token.as_ref() else {
        return false;
    };
    if !peer_allowed(app, peer) {
        return false;
    }
    let Some(raw) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some((scheme, presented)) = raw.split_once(' ') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("bearer") && ct_eq(presented.trim().as_bytes(), secret.as_bytes())
}

#[derive(Deserialize)]
pub struct CheckBody {
    email: String,
}

#[derive(Serialize)]
pub struct CheckReply {
    exists: bool,
    suspended: bool,
}

/// `POST /internal/account-check`: tells rayelinux.com (after Discord OAuth and
/// strict rate limiting) whether an email address already has a verified Raye
/// account and whether it is suspended.
pub async fn account_check(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CheckBody>,
) -> Response {
    if !authorized(&app, peer.ip(), &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(email) = normalize_email(&body.email) else {
        return (StatusCode::OK, Json(CheckReply { exists: false, suspended: false })).into_response();
    };
    let row: std::result::Result<Option<(bool,)>, _> = sqlx::query_as(
        "SELECT suspended_at IS NOT NULL FROM accounts WHERE email = $1 AND email_verified",
    )
    .bind(&email)
    .fetch_optional(&app.db)
    .await;
    match row {
        Ok(Some((suspended,))) => (StatusCode::OK, Json(CheckReply { exists: true, suspended })).into_response(),
        Ok(None) => (StatusCode::OK, Json(CheckReply { exists: false, suspended: false })).into_response(),
        Err(e) => crate::error::Error::from(e).into_response(),
    }
}

#[derive(Serialize)]
pub struct StatusReply {
    exists: bool,
    email_verified: bool,
    suspended: bool,
}

/// `GET /internal/account-status/{id}`: tells rayelinux.com whether an account
/// id exists, is verified, and is suspended.
pub async fn account_status(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if !authorized(&app, peer.ip(), &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let row: std::result::Result<Option<(bool, bool)>, _> = sqlx::query_as(
        "SELECT email_verified, suspended_at IS NOT NULL FROM accounts WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await;
    match row {
        Ok(Some((email_verified, suspended))) => {
            (StatusCode::OK, Json(StatusReply { exists: true, email_verified, suspended })).into_response()
        }
        Ok(None) => {
            (StatusCode::OK, Json(StatusReply { exists: false, email_verified: false, suspended: false }))
                .into_response()
        }
        Err(e) => crate::error::Error::from(e).into_response(),
    }
}
