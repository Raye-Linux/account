//! Invitations from the Raye Team: `raye-account-server invite <email> <by>`
//! mails a link; `/invite?token=...` creates the account with that address
//! already confirmed (the link proves it) and signs the person in.
//!
//! GET only shows the form, so a mail scanner that opens every link cannot
//! spend the invitation.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Form;
use raye_account_common::random_token;
use serde::Deserialize;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::pages::{escape, Lang};
use crate::tokens::ClientIp;
use crate::web::{alert, finish, plain, tr, MaybeWeb};
use crate::{mail, ratelimit, tokens, Shared};

const INVITE_TTL_DAYS: i64 = 7;

/// Who invited, as it may appear in a letter: plain letters, digits and a
/// few signs, at most 40.
fn clean_name(by: &str) -> Option<String> {
    let n: String = by.chars().filter(|c| c.is_ascii_alphanumeric() || " ._-".contains(*c)).take(40).collect();
    let n = n.trim().to_owned();
    (!n.is_empty()).then_some(n)
}

/// `invite <email> <invited-by>`: "sent", or "exists" when the address
/// already has a confirmed account (nothing is sent then).
pub async fn command(app: &Shared, args: &[String]) -> std::result::Result<String, String> {
    let [email, by] = args else { return Err("usage: invite <email> <invited-by>".into()) };
    let email = crate::oauth::normalize_email(email).ok_or("not a valid address")?;
    let by = clean_name(by).ok_or("invited-by must be a name")?;
    let e = |e: sqlx::Error| e.to_string();
    let taken: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM accounts WHERE email = $1 AND email_verified")
        .bind(&email)
        .fetch_optional(&app.db)
        .await
        .map_err(e)?;
    if taken.is_some() {
        return Ok("exists".into());
    }
    let token = random_token();
    let mut tx = app.db.begin().await.map_err(e)?;
    // a new invitation replaces an older one for the same address
    sqlx::query("DELETE FROM invites WHERE expires_at < now() OR email = $1")
        .bind(&email)
        .execute(&mut *tx)
        .await
        .map_err(e)?;
    sqlx::query("INSERT INTO invites (token_hash, email, invited_by, expires_at) VALUES ($1, $2, $3, $4)")
        .bind(tokens::hash(&token))
        .bind(&email)
        .bind(&by)
        .bind(OffsetDateTime::now_utc() + Duration::days(INVITE_TTL_DAYS))
        .execute(&mut *tx)
        .await
        .map_err(e)?;
    tx.commit().await.map_err(e)?;
    app.post(&email, mail::invite_letter(&app.link("/invite", &token), &by));
    Ok("sent".into())
}

async fn find(app: &Shared, token: &str) -> crate::error::Result<Option<(String, String)>> {
    Ok(sqlx::query_as("SELECT email, invited_by FROM invites WHERE token_hash = $1 AND expires_at > now()")
        .bind(tokens::hash(token))
        .fetch_optional(&app.db)
        .await?)
}

fn dead_link(app: &Shared, lang: Lang) -> Response {
    let body = format!(
        "<h1>{}</h1><p class=\"lead\">{}</p><p><a href=\"/signin\">{}</a></p>",
        tr(lang, "This invitation can't be used", "Cette invitation n'est plus valable"),
        tr(lang, "It was already used or it expired. Ask the Raye Team for a new one, or sign in if you already have an account.",
           "Elle a déjà servi ou elle a expiré. Demandez-en une nouvelle à l'équipe Raye, ou connectez-vous si vous avez déjà un compte."),
        tr(lang, "Sign in", "Se connecter"),
    );
    plain(app, lang, None, tr(lang, "Invitation", "Invitation"), &body, StatusCode::BAD_REQUEST)
}

#[allow(clippy::too_many_arguments)]
fn form(app: &Shared, lang: Lang, token: &str, email: &str, by: &str, name: &str, error: Option<&str>, status: StatusCode) -> Response {
    let body = format!(
        "<h1>{title}</h1><p class=\"lead\">{lead}</p>{err}\
         <form method=\"post\" action=\"/invite\"><input type=\"hidden\" name=\"token\" value=\"{token}\">\
         <div class=\"who\"><span class=\"who-email\">{email}</span></div>\
         <input type=\"text\" name=\"username\" value=\"{email}\" autocomplete=\"username\" hidden>\
         <label for=\"name\">{name_l}</label><input id=\"name\" name=\"name\" maxlength=\"64\" value=\"{name}\" autocomplete=\"nickname\" required autofocus>\
         <label for=\"password\">{pw_l}</label><input id=\"password\" name=\"password\" type=\"password\" minlength=\"10\" maxlength=\"1024\" autocomplete=\"new-password\" required>\
         <p class=\"aside\">{pw_hint}</p>\
         <button type=\"submit\" class=\"primary\">{go}</button></form>",
        title = tr(lang, "Create your Raye account", "Créez votre compte Raye"),
        lead = escape(&match lang {
            Lang::Fr => format!("{by} vous invite dans l'équipe Raye. Vous serez connecté dès la création."),
            _ => format!("{by} invited you to the Raye Team. You are signed in as soon as it is created."),
        }),
        err = error.map(alert).unwrap_or_default(),
        token = escape(token),
        email = escape(email),
        name = escape(name),
        name_l = tr(lang, "Your name", "Votre nom"),
        pw_l = tr(lang, "Password", "Mot de passe"),
        pw_hint = tr(lang, "At least 10 characters.", "Au moins 10 caractères."),
        go = tr(lang, "Create my account", "Créer mon compte"),
    );
    plain(app, lang, None, tr(lang, "Create your Raye account", "Créez votre compte Raye"), &body, status)
}

#[derive(Deserialize)]
pub struct InviteQuery {
    token: Option<String>,
}

pub async fn page(State(app): State<Shared>, lang: Lang, Query(q): Query<InviteQuery>) -> Response {
    let Some(token) = q.token.filter(|t| crate::email::token_shaped(t)) else { return dead_link(&app, lang) };
    match find(&app, &token).await {
        Ok(Some((email, by))) => form(&app, lang, &token, &email, &by, "", None, StatusCode::OK),
        Ok(None) => dead_link(&app, lang),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
pub struct InviteForm {
    token: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    password: String,
}

pub async fn submit(
    State(app): State<Shared>,
    lang: Lang,
    ClientIp(ip): ClientIp,
    MaybeWeb(old): MaybeWeb,
    Form(f): Form<InviteForm>,
) -> Response {
    if !crate::email::token_shaped(&f.token) {
        return dead_link(&app, lang);
    }
    if !app.limits.take("invite-ip", &ip.to_string(), ratelimit::SIGN_UP_IP) {
        return dead_link(&app, lang);
    }
    let (email, by) = match find(&app, &f.token).await {
        Ok(Some(found)) => found,
        Ok(None) => return dead_link(&app, lang),
        Err(e) => return e.into_response(),
    };
    let again = |msg| form(&app, lang, &f.token, &email, &by, &f.name, Some(msg), StatusCode::BAD_REQUEST);
    if !crate::oauth::display_name_ok(&f.name) {
        return again(tr(lang, "Enter a name.", "Entrez un nom."));
    }
    if !crate::oauth::password_ok(&f.password) {
        return again(tr(lang, "The password needs at least 10 characters.", "Le mot de passe doit faire au moins 10 caractères."));
    }
    let hash = match crate::oauth::new_hash(&app, f.password.clone()).await {
        Ok(h) => h,
        Err(e) => return e.into_response(),
    };
    match create(&app, &f.token, &hash, f.name.trim()).await {
        Ok(Some(id)) => finish(&app, id, old, "/account").await,
        Ok(None) => dead_link(&app, lang),
        Err(e) => e.into_response(),
    }
}

/// Spends the invitation and creates the account, once. None when the
/// invitation is gone or the address got an account meanwhile.
async fn create(app: &Shared, token: &str, password_hash: &str, name: &str) -> crate::error::Result<Option<Uuid>> {
    let mut tx = app.db.begin().await?;
    let row: Option<(String,)> =
        sqlx::query_as("DELETE FROM invites WHERE token_hash = $1 AND expires_at > now() RETURNING email")
            .bind(tokens::hash(token))
            .fetch_optional(&mut *tx)
            .await?;
    let Some((email,)) = row else { return Ok(None) };
    sqlx::query("DELETE FROM accounts WHERE email = $1 AND NOT email_verified").bind(&email).execute(&mut *tx).await?;
    let id = Uuid::new_v4();
    let done = sqlx::query(
        "INSERT INTO accounts (id, email, email_verified, password_hash, display_name)
         VALUES ($1, $2, true, $3, $4) ON CONFLICT (email) DO NOTHING",
    )
    .bind(id)
    .bind(&email)
    .bind(password_hash)
    .bind(name)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() == 0 {
        tx.commit().await?;
        return Ok(None);
    }
    sqlx::query("DELETE FROM pending_signups WHERE email = $1").bind(&email).execute(&mut *tx).await?;
    tx.commit().await?;
    tracing::info!(account_id = %id, "account created from an invitation");
    Ok(Some(id))
}

#[cfg(test)]
mod tests {
    use super::clean_name;

    #[test]
    fn the_inviter_name_is_plain() {
        assert_eq!(clean_name("staff:techoraye").as_deref(), Some("stafftechoraye"));
        assert_eq!(clean_name("mod.one").as_deref(), Some("mod.one"));
        assert_eq!(clean_name("<b>x</b>").as_deref(), Some("bxb"));
        assert_eq!(clean_name(" :: "), None);
    }
}
