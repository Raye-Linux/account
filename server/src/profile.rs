//! Public profiles and badges.
//!
//! Private by default: an account shows nothing to anyone until its owner
//! picks a handle and turns the profile on. A public profile shows the
//! handle, the picture and the badges, never the display name or the
//! address. A missing profile and a private one get the same 404, so a
//! handle cannot be used to learn whether an account exists behind it.
//!
//! Badges are given by the Raye Team from the server's command line
//! (`raye-account-server badge ...`); no request can grant one.

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::pages::{escape, Lang};
use crate::ratelimit::Rule;
use crate::tokens::{limit_key, AuthDevice, ClientIp};
use crate::Shared;
use raye_account_common::api::{PublicBadge, PublicProfile};

/// Profile lookups per address: generous for people, useless for walking
/// through every possible handle.
pub const PROFILE_IP: Rule = Rule { burst: 30.0, per_minute: 30.0 };

/// Every badge there is, with its label in both languages. The database
/// refuses any other id (migration 0007).
pub const BADGES: &[(&str, &str, &str)] = &[
    ("og-tester", "OG Tester", "Testeur de la première heure"),
    ("beta-tester", "Beta tester", "Testeur bêta"),
    ("translator", "Translator", "Traducteur"),
    ("developer", "Developer", "Développeur"),
    ("moderator", "Moderator", "Modérateur"),
    ("designer", "Designer", "Designer"),
    ("raye-team", "Raye Team", "Équipe Raye"),
];

pub fn badge_label(id: &str, lang: Lang) -> Option<&'static str> {
    BADGES.iter().find(|b| b.0 == id).map(|b| if lang == Lang::Fr { b.2 } else { b.1 })
}

/// Names a stranger could pass off as the project itself.
const RESERVED: &[&str] = &[
    "admin", "administrator", "root", "raye", "rayelinux", "raye-linux", "raye-team", "team", "staff", "support",
    "help", "moderator", "mod", "official", "security", "system", "account", "accounts", "settings", "api", "www",
    "mail", "postmaster", "abuse", "null", "undefined",
];

/// 3 to 24 of a-z, 0-9, `-` and `_`, starting and ending with a letter or a
/// digit, case folded, not reserved. The same shape as the database check.
pub fn handle_ok(raw: &str) -> Option<String> {
    let h = raw.trim().to_ascii_lowercase();
    let b = h.as_bytes();
    let inner = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_';
    let edge = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let shape = (3..=24).contains(&b.len()) && b.iter().all(inner) && edge(&b[0]) && edge(&b[b.len() - 1]);
    (shape && !RESERVED.contains(&h.as_str())).then_some(h)
}

pub async fn badges_of(app: &Shared, account: Uuid) -> Result<Vec<String>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT badge FROM account_badges WHERE account_id = $1 ORDER BY granted_at, badge")
            .bind(account)
            .fetch_all(&app.db)
            .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

/// The account behind a handle, only when its profile is public.
async fn public_account(app: &Shared, handle: &str) -> Result<Option<(Uuid, String, bool)>> {
    let Some(h) = handle_ok(handle) else { return Ok(None) };
    Ok(sqlx::query_as(
        "SELECT id, handle, avatar_png IS NOT NULL FROM accounts
          WHERE handle = $1 AND profile_public AND email_verified",
    )
    .bind(h)
    .fetch_optional(&app.db)
    .await?)
}

fn limited(app: &Shared, ip: std::net::IpAddr) -> bool {
    !app.limits.take("profile-ip", &limit_key(ip).to_string(), PROFILE_IP)
}

/// `GET /v1/profiles/{handle}`: no sign-in, JSON.
pub async fn get_public(
    State(app): State<Shared>,
    ClientIp(ip): ClientIp,
    lang: Lang,
    Path(handle): Path<String>,
) -> Result<Json<PublicProfile>> {
    if limited(&app, ip) {
        return Err(Error::TooMany);
    }
    let (id, handle, has_photo) = public_account(&app, &handle).await?.ok_or(Error::NotFound)?;
    let badges = badges_of(&app, id)
        .await?
        .into_iter()
        .filter_map(|b| badge_label(&b, lang).map(|l| PublicBadge { id: b, label: l.to_owned() }))
        .collect();
    Ok(Json(PublicProfile { handle, has_photo, badges }))
}

/// `GET /u/{handle}`: the profile page.
pub async fn page(State(app): State<Shared>, ClientIp(ip): ClientIp, lang: Lang, Path(handle): Path<String>) -> Response {
    let fr = lang == Lang::Fr;
    if limited(&app, ip) {
        return crate::pages::problem(&app, lang, crate::pages::Msg::TooMany);
    }
    let found = match public_account(&app, &handle).await {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    let Some((id, handle, has_photo)) = found else {
        let body = format!(
            "<h1>{}</h1><p class=\"lead\">{}</p>",
            if fr { "Profil introuvable" } else { "No such profile" },
            if fr { "Ce profil n'existe pas, ou son propriétaire ne l'a pas rendu public." } else { "This profile does not exist, or its owner has not made it public." }
        );
        return crate::pages::page_status(&app, lang, if fr { "Profil" } else { "Profile" }, &body, StatusCode::NOT_FOUND);
    };
    let badges = match badges_of(&app, id).await {
        Ok(b) => b,
        Err(e) => return e.into_response(),
    };
    let avatar = if has_photo {
        format!("<img class=\"avatar big\" src=\"/u/{h}/photo\" alt=\"\" width=\"72\" height=\"72\">", h = escape(&handle))
    } else {
        format!("<span class=\"avatar big\" aria-hidden=\"true\">{}</span>", escape(&handle[..1].to_ascii_uppercase()))
    };
    let list = if badges.is_empty() {
        format!("<p class=\"hint\">{}</p>", if fr { "Pas encore de badge." } else { "No badges yet." })
    } else {
        format!(
            "<ul class=\"badges\" aria-label=\"{}\">{}</ul>",
            if fr { "Badges" } else { "Badges" },
            badges
                .iter()
                .filter_map(|b| badge_label(b, lang))
                .map(|l| format!("<li class=\"badge\">{}</li>", escape(l)))
                .collect::<String>()
        )
    };
    let body = format!(
        "<div class=\"profile\">{avatar}<h1>@{h}</h1><p class=\"lead\">{sub}</p>{list}</div>",
        h = escape(&handle),
        sub = if fr { "Membre de la communauté Raye" } else { "Member of the Raye community" },
    );
    crate::pages::page_status(&app, lang, &format!("@{handle}"), &body, StatusCode::OK)
}

/// `GET /u/{handle}/photo`: the picture, only behind a public profile.
pub async fn photo(State(app): State<Shared>, ClientIp(ip): ClientIp, Path(handle): Path<String>) -> Response {
    if limited(&app, ip) {
        return Error::TooMany.into_response();
    }
    let Ok(Some((id, _, true))) = public_account(&app, &handle).await else {
        return Error::NotFound.into_response();
    };
    let png: Option<(Option<Vec<u8>>,)> = match sqlx::query_as("SELECT avatar_png FROM accounts WHERE id = $1")
        .bind(id)
        .fetch_optional(&app.db)
        .await
    {
        Ok(p) => p,
        Err(e) => return Error::from(e).into_response(),
    };
    match png.and_then(|p| p.0) {
        Some(p) => ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "public, max-age=300")], p).into_response(),
        None => Error::NotFound.into_response(),
    }
}

#[derive(Deserialize)]
pub struct ProfilePatch {
    /// Empty or absent: no handle (which also makes the profile private).
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub public: bool,
}

/// What a change of profile settings came to, for both the API and the site.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Saved,
    BadHandle,
    Taken,
}

pub async fn set(app: &Shared, account: Uuid, p: &ProfilePatch) -> Result<Outcome> {
    let raw = p.handle.as_deref().map(str::trim).filter(|h| !h.is_empty());
    let handle = match raw {
        None => None,
        Some(h) => match handle_ok(h) {
            Some(h) => Some(h),
            None => return Ok(Outcome::BadHandle),
        },
    };
    // No handle, nothing to show: the profile cannot be public.
    let public = p.public && handle.is_some();
    let r = sqlx::query("UPDATE accounts SET handle = $2, profile_public = $3, updated_at = now() WHERE id = $1")
        .bind(account)
        .bind(&handle)
        .bind(public)
        .execute(&app.db)
        .await;
    match r {
        Ok(_) => Ok(Outcome::Saved),
        Err(sqlx::Error::Database(d)) if d.constraint() == Some("accounts_handle") => Ok(Outcome::Taken),
        Err(e) => Err(e.into()),
    }
}

/// `PATCH /v1/me/profile`, from Settings on the PC.
pub async fn patch_api(
    State(app): State<Shared>,
    auth: AuthDevice,
    Json(p): Json<ProfilePatch>,
) -> Result<Json<raye_account_common::api::Me>> {
    match set(&app, auth.account_id, &p).await? {
        Outcome::Saved => crate::me::get_me(State(app), auth).await,
        Outcome::BadHandle => Err(Error::BadRequest("handle: 3 to 24 of a-z, 0-9, - and _")),
        Outcome::Taken => Err(Error::BadRequest("handle: taken")),
    }
}

/// The team's command line: `raye-account-server badge grant|revoke|list <email> [badge]`.
pub async fn command(db: &sqlx::PgPool, args: &[String]) -> std::result::Result<String, String> {
    let usage = "usage: badge grant|revoke <email> <badge> | badge list <email>";
    let (verb, email) = match args {
        [v, e, ..] => (v.as_str(), e.trim().to_ascii_lowercase()),
        _ => return Err(usage.into()),
    };
    let id: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM accounts WHERE email = $1")
        .bind(&email)
        .fetch_optional(db)
        .await
        .map_err(|e| e.to_string())?;
    let Some((id,)) = id else { return Err(format!("no account for {email}")) };
    let badge = || -> std::result::Result<&str, String> {
        let b = args.get(2).map(String::as_str).ok_or(usage)?;
        BADGES.iter().any(|x| x.0 == b).then_some(b).ok_or_else(|| {
            format!("unknown badge {b}; one of: {}", BADGES.iter().map(|x| x.0).collect::<Vec<_>>().join(", "))
        })
    };
    match verb {
        "grant" => {
            sqlx::query("INSERT INTO account_badges (account_id, badge) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                .bind(id)
                .bind(badge()?)
                .execute(db)
                .await
                .map_err(|e| e.to_string())?;
        }
        "revoke" => {
            sqlx::query("DELETE FROM account_badges WHERE account_id = $1 AND badge = $2")
                .bind(id)
                .bind(badge()?)
                .execute(db)
                .await
                .map_err(|e| e.to_string())?;
        }
        "list" => {}
        _ => return Err(usage.into()),
    }
    let rows: Vec<(String,)> = sqlx::query_as("SELECT badge FROM account_badges WHERE account_id = $1 ORDER BY badge")
        .bind(id)
        .fetch_all(db)
        .await
        .map_err(|e| e.to_string())?;
    Ok(format!("{email}: {}", rows.into_iter().map(|r| r.0).collect::<Vec<_>>().join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_have_one_shape() {
        assert_eq!(handle_ok(" Ana_T "), Some("ana_t".into()));
        assert_eq!(handle_ok("a-1"), Some("a-1".into()));
        for bad in ["ab", "-ana", "ana-", "an a", "ana.t", "émile", &"a".repeat(25), "admin", "Raye", "raye-team", "<b>"] {
            assert_eq!(handle_ok(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_badge_has_both_labels() {
        for (id, en, fr) in BADGES {
            assert!(!en.is_empty() && !fr.is_empty(), "{id}");
        }
        assert_eq!(badge_label("og-tester", Lang::En), Some("OG Tester"));
        assert_eq!(badge_label("nope", Lang::En), None);
    }

    #[test]
    fn the_migration_allows_exactly_the_badges_named_here() {
        let sql = include_str!("../migrations/0007_public_profiles.sql");
        for (id, _, _) in BADGES {
            assert!(sql.contains(&format!("'{id}'")), "{id} missing from the database check");
        }
        assert_eq!(sql.matches("', '").count() + 1, BADGES.len(), "the check lists other badges");
    }
}
