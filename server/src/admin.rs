//! The admin panel: staff only, two-step sign-in required.
//!
//! Find an account by its public name or its address, see its badges and
//! role, give or take a badge, make someone a moderator, suspend or restore
//! an account, and read the log of every one of these actions.
//!
//! Nobody else can tell the panel exists: a visitor who is signed out or who
//! is not staff gets the same empty 404 as any page that is not there.
//! Addresses are never shown whole, not even to the staff. "staff" itself is
//! given only from the server's command line (`raye-account-server role`).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Form;
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::pages::{escape, Lang};
use crate::profile::{badge_label, BADGES};
use crate::ratelimit::Rule;
use crate::web::{alert, back, bad_form, csrf_field, note, shell, to_signin, tr, MaybeWeb, Nav, Web};
use crate::Shared;

/// Every page and action of the panel, per staff account.
pub const ADMIN_STAFF: Rule = Rule { burst: 60.0, per_minute: 30.0 };
const SEARCH_MAX: i64 = 25;
const LOG_PAGE: i64 = 100;
pub const ROLES: &[&str] = &["member", "moderator", "staff"];

/// "ana.tremblay@gmail.com" -> "a***@g***.com". Enough to tell two accounts
/// apart, never enough to write to someone.
pub fn mask_email(email: &str) -> String {
    let Some((local, domain)) = email.rsplit_once('@') else { return "***".into() };
    let first = |s: &str| s.chars().next().map(String::from).unwrap_or_default();
    let tld = domain.rfind('.').map(|i| &domain[i..]).unwrap_or("");
    format!("{}***@{}***{}", first(local), first(domain), tld)
}

/// The visitor, when they are staff with a second step on their sign-in.
/// Anyone else: the 404 of a page that does not exist.
async fn staff(app: &Shared, who: Option<Web>) -> std::result::Result<Web, Response> {
    let Some(w) = who.filter(|w| w.role == "staff") else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    if !app.limits.take("admin", &w.account_id.to_string(), ADMIN_STAFF) {
        let mut res = crate::pages::problem(app, w.lang, crate::pages::Msg::TooMany);
        *res.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        return Err(res);
    }
    let two_step: Option<(bool,)> = match sqlx::query_as(
        "SELECT totp_enabled OR EXISTS (SELECT 1 FROM passkeys p WHERE p.account_id = a.id) FROM accounts a WHERE a.id = $1",
    )
    .bind(w.account_id)
    .fetch_optional(&app.db)
    .await
    {
        Ok(r) => r,
        Err(e) => return Err(Error::from(e).into_response()),
    };
    if !two_step.is_some_and(|r| r.0) {
        let l = w.lang;
        let body = format!(
            "<h1>{}</h1>{}<p><a class=\"button\" href=\"/account/security\">{}</a></p>",
            tr(l, "Admin", "Administration"),
            alert(tr(
                l,
                "The admin panel needs a second step on your sign-in: turn on the authenticator app or add a passkey first.",
                "Le panneau d'administration exige une deuxième étape à la connexion : activez d'abord l'application d'authentification ou ajoutez une clé d'accès."
            )),
            tr(l, "Go to Security", "Aller à Sécurité"),
        );
        let mut res = shell(app, &w, Nav::Admin, "/account/admin", tr(l, "Admin", "Administration"), &body);
        *res.status_mut() = StatusCode::FORBIDDEN;
        return Err(res);
    }
    Ok(w)
}

const OWNER_HANDLE: &str = "techoraye";

async fn is_owner(db: &sqlx::PgPool, account_id: Uuid) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT lower(coalesce(handle, '')) = $2 FROM accounts WHERE id = $1",
    )
    .bind(account_id)
    .bind(OWNER_HANDLE)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

fn role_label(role: &str, l: Lang) -> &'static str {
    match role {
        "staff" => "Raye Team",
        "moderator" => tr(l, "Moderator", "Modérateur"),
        _ => tr(l, "Member", "Membre"),
    }
}

fn when(t: OffsetDateTime) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", t.year(), t.month() as u8, t.day(), t.hour(), t.minute())
}

/// How an account is named in the panel: its public name, else its masked address.
fn label(handle: Option<&str>, email: Option<&str>, l: Lang) -> String {
    match (handle, email) {
        (Some(h), _) => format!("@{h}"),
        (None, Some(e)) => mask_email(e),
        (None, None) => tr(l, "closed account", "compte fermé").to_owned(),
    }
}

async fn write_log(app: &Shared, actor: Option<Uuid>, target: Uuid, action: &str, detail: &str) -> Result<()> {
    log_to(&app.db, actor, target, action, detail).await
}

pub(crate) async fn log_to(db: &sqlx::PgPool, actor: Option<Uuid>, target: Uuid, action: &str, detail: &str) -> Result<()> {
    sqlx::query("INSERT INTO admin_log (actor, target, action, detail) VALUES ($1, $2, $3, $4)")
        .bind(actor)
        .bind(target)
        .bind(action)
        .bind(detail.chars().take(200).collect::<String>())
        .execute(db)
        .await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct SearchQuery {
    done: Option<String>,
}

#[derive(Deserialize)]
pub struct SearchForm {
    csrf: String,
    q: String,
}

/// A POST, so that an address typed here never ends up in an address bar,
/// a browser history or a server log. An address is not written back.
fn search_form(w: &Web, q: &str) -> String {
    let l = w.lang;
    let q = if q.contains('@') { "" } else { q };
    format!(
        "<form method=\"post\" action=\"/account/admin\" class=\"panel\" role=\"search\">{csrf}\
         <label for=\"q\">{lab}</label><input id=\"q\" name=\"q\" value=\"{q}\" maxlength=\"254\" autocomplete=\"off\">\
         <button type=\"submit\">{go}</button></form>",
        csrf = csrf_field(w),
        lab = tr(l, "Public name, address or account id", "Nom public, adresse ou identifiant du compte"),
        q = escape(q),
        go = tr(l, "Search", "Rechercher"),
    )
}

/// `GET /account/admin`: the search form.
pub async fn home(State(app): State<Shared>, MaybeWeb(who): MaybeWeb, Query(sq): Query<SearchQuery>) -> Response {
    let w = match staff(&app, who).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    search_page(&app, &w, "", sq.done.as_deref()).await
}

/// `POST /account/admin`: the search itself.
pub async fn search(State(app): State<Shared>, MaybeWeb(who): MaybeWeb, Form(f): Form<SearchForm>) -> Response {
    let w = match staff(&app, who).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if !w.csrf_ok(&f.csrf) {
        return bad_form(&app, w.lang);
    }
    search_page(&app, &w, f.q.trim(), None).await
}

async fn search_page(app: &Shared, w: &Web, q: &str, done: Option<&str>) -> Response {
    let l = w.lang;
    let mut results = String::new();
    if (2..=254).contains(&q.len()) {
        // An address must be typed whole; a public name may be its start.
        let rows: std::result::Result<Vec<(Uuid, Option<String>, String, String, Option<OffsetDateTime>, i64)>, _> =
            sqlx::query_as(
                "SELECT a.id, a.handle, a.email, a.role, a.suspended_at,
                        (SELECT count(*) FROM account_badges b WHERE b.account_id = a.id)
                   FROM accounts a
                  WHERE a.email = lower($1)
                     OR a.handle LIKE replace(replace(replace(lower($1), '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '%'
                     OR a.id::text = lower($1)
                  ORDER BY a.handle NULLS LAST, a.created_at
                  LIMIT $2",
            )
            .bind(q)
            .bind(SEARCH_MAX)
            .fetch_all(&app.db)
            .await;
        let rows = match rows {
            Ok(r) => r,
            Err(e) => return Error::from(e).into_response(),
        };
        if rows.is_empty() {
            results = note(tr(l, "No account matches.", "Aucun compte ne correspond."));
        } else {
            let items: String = rows
                .iter()
                .map(|(id, handle, email, role, suspended, badges)| {
                    format!(
                        "<li><a href=\"/account/admin/u/{id}\"><strong>{name}</strong></a> <span>{mail}</span> \
                         <span class=\"badge\">{role}</span>{susp} <span>{n} {b}</span></li>",
                        name = escape(&handle.as_ref().map(|h| format!("@{h}")).unwrap_or_else(|| "—".into())),
                        mail = escape(&mask_email(email)),
                        role = role_label(role, l),
                        susp = if suspended.is_some() {
                            format!(" <span class=\"badge\">{}</span>", tr(l, "Suspended", "Suspendu"))
                        } else {
                            String::new()
                        },
                        n = badges,
                        b = tr(l, "badge(s)", "badge(s)"),
                    )
                })
                .collect();
            results = format!("<section class=\"panel\"><ul class=\"admin-list\">{items}</ul></section>");
        }
    }
    let done = match done {
        Some("self") => alert(tr(l, "You cannot do that to your own account.", "Vous ne pouvez pas faire cela à votre propre compte.")),
        _ => String::new(),
    };
    let body = format!(
        "<h1>{t}</h1><p class=\"lead\">{lead}</p>{done}{form}{results}<p><a href=\"/account/admin/log\">{log}</a></p>",
        t = tr(l, "Admin", "Administration"),
        lead = tr(
            l,
            "Every action here is written to the log with your name and the time.",
            "Chaque action faite ici est inscrite au journal avec votre nom et l'heure."
        ),
        form = search_form(w, q),
        log = tr(l, "Action log", "Journal des actions"),
    );
    shell(app, w, Nav::Admin, "/account/admin", tr(l, "Admin", "Administration"), &body)
}

#[derive(Deserialize)]
pub struct DoneQuery {
    done: Option<String>,
}

/// `GET /account/admin/u/{id}`
pub async fn account(
    State(app): State<Shared>,
    MaybeWeb(who): MaybeWeb,
    Path(id): Path<Uuid>,
    Query(d): Query<DoneQuery>,
) -> Response {
    let w = match staff(&app, who).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    match account_page(&app, &w, id, d.done.as_deref()).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn account_page(app: &Shared, w: &Web, id: Uuid, done: Option<&str>) -> Result<Response> {
    let l = w.lang;
    #[allow(clippy::type_complexity)]
    let row: Option<(Option<String>, String, String, String, OffsetDateTime, Option<OffsetDateTime>, Option<String>, bool)> =
        sqlx::query_as(
            "SELECT handle, email, display_name, role, created_at, suspended_at, suspend_reason, profile_public
               FROM accounts WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&app.db)
        .await?;
    let Some((handle, email, name, role, created, suspended, reason, public)) = row else {
        return Err(Error::NotFound);
    };
    let badges = crate::profile::badges_of(app, id).await?;
    let csrf = csrf_field(w);
    let base = format!("/account/admin/u/{id}");
    let done = match done {
        Some("badge") | Some("role") | Some("suspend") | Some("restore") => note(tr(l, "Done. It is in the log.", "C'est fait. C'est inscrit au journal.")),
        Some("self") => alert(tr(l, "You cannot do that to your own account.", "Vous ne pouvez pas faire cela à votre propre compte.")),
        Some("staff") => alert(tr(
            l,
            "Staff accounts change only from the server's command line.",
            "Les comptes de l'équipe ne se changent que depuis la ligne de commande du serveur."
        )),
        Some("error") => alert(tr(l, "That didn't work. Check what you entered and try again.", "Cela n'a pas fonctionné. Vérifiez ce que vous avez entré, puis réessayez.")),
        _ => String::new(),
    };
    let held: String = badges
        .iter()
        .map(|b| {
            format!(
                "<li><span class=\"badge\">{label}</span><form method=\"post\" action=\"{base}/badge\" class=\"inline\">{csrf}\
                 <input type=\"hidden\" name=\"badge\" value=\"{b}\"><input type=\"hidden\" name=\"action\" value=\"revoke\">\
                 <button type=\"submit\" class=\"secondary\">{take}</button></form></li>",
                label = badge_label(b, l).unwrap_or("?"),
                b = escape(b),
                take = tr(l, "Take away", "Retirer"),
            )
        })
        .collect();
    let options: String = BADGES
        .iter()
        .filter(|b| !badges.iter().any(|h| h == b.0))
        .map(|b| format!("<option value=\"{}\">{}</option>", b.0, if l == Lang::Fr { b.2 } else { b.1 }))
        .collect();
    let give = if options.is_empty() {
        String::new()
    } else {
        format!(
            "<form method=\"post\" action=\"{base}/badge\">{csrf}<input type=\"hidden\" name=\"action\" value=\"grant\">\
             <label for=\"badge\">{lab}</label><select id=\"badge\" name=\"badge\">{options}</select>\
             <button type=\"submit\">{go}</button></form>",
            lab = tr(l, "Give a badge", "Donner un badge"),
            go = tr(l, "Give", "Donner"),
        )
    };
    let is_self = id == w.account_id;
    let actor_owner = is_owner(&app.db, w.account_id).await;
    let target_owner = handle.as_deref().map(|h| h.eq_ignore_ascii_case(OWNER_HANDLE)).unwrap_or(false);
    let role_form = if is_self || target_owner {
        format!("<p>{}</p>", tr(l, "The owner role cannot be changed here.", "Le rôle du propriétaire ne peut pas être modifié ici."))
    } else if actor_owner {
        let opts: String = ROLES
            .iter()
            .map(|r| {
                let sel = if *r == role { " selected" } else { "" };
                format!("<option value=\"{r}\"{sel}>{}</option>", role_label(r, l))
            })
            .collect();
        format!(
            "<form method=\"post\" action=\"{base}/role\">{csrf}<label for=\"role\">{lab}</label>\
             <select id=\"role\" name=\"role\">{opts}</select>\
             <button type=\"submit\" class=\"secondary\">{go}</button></form>",
            lab = tr(l, "Set role", "Définir le rôle"),
            go = tr(l, "Save role", "Enregistrer le rôle"),
        )
    } else if role == "staff" {
        format!("<p>{}</p>", tr(l, "Only the owner can change Raye Team accounts.", "Seul le propriétaire peut modifier les comptes Raye Team."))
    } else {
        let other = if role == "moderator" { "member" } else { "moderator" };
        format!(
            "<form method=\"post\" action=\"{base}/role\">{csrf}<input type=\"hidden\" name=\"role\" value=\"{other}\">\
             <button type=\"submit\" class=\"secondary\">{go}</button></form>",
            go = if other == "moderator" { tr(l, "Make moderator", "Nommer modérateur") } else { tr(l, "Make member again", "Remettre membre") },
        )
    };
    let suspend_form = if is_self || target_owner || (role == "staff" && !actor_owner) {
        String::new()
    } else if let Some(at) = suspended {
        format!(
            "<p>{since} {at}{why}</p><form method=\"post\" action=\"{base}/suspend\">{csrf}\
             <input type=\"hidden\" name=\"action\" value=\"restore\"><button type=\"submit\">{go}</button></form>",
            since = tr(l, "Suspended since", "Suspendu depuis le"),
            at = when(at),
            why = reason.as_deref().map(|r| format!(" — {}", escape(r))).unwrap_or_default(),
            go = tr(l, "Restore the account", "Réactiver le compte"),
        )
    } else {
        format!(
            "<form method=\"post\" action=\"{base}/suspend\">{csrf}<input type=\"hidden\" name=\"action\" value=\"suspend\">\
             <label for=\"reason\">{lab}</label><input id=\"reason\" name=\"reason\" maxlength=\"200\" required>\
             <button type=\"submit\" class=\"danger\">{go}</button></form><p>{what}</p>",
            lab = tr(l, "Reason (kept in the log)", "Motif (gardé au journal)"),
            go = tr(l, "Suspend the account", "Suspendre le compte"),
            what = tr(
                l,
                "Suspending signs the account out everywhere and stops it from signing in again. Nothing is deleted.",
                "Suspendre déconnecte le compte partout et l'empêche de se reconnecter. Rien n'est supprimé."
            ),
        )
    };
    let log = log_rows(app, l, Some(id), 20).await?;
    let body = format!(
        "<p><a href=\"/account/admin\">{backt}</a></p><h1>{title}</h1>{done}\
         <section class=\"panel\"><dl>\
         <dt>{nh}</dt><dd>{handle}</dd><dt>{nn}</dt><dd>{name}</dd><dt>{ne}</dt><dd>{email}</dd>\
         <dt>{nr}</dt><dd>{role}</dd><dt>{nc}</dt><dd>{created}</dd><dt>{np}</dt><dd>{public}</dd></dl></section>\
         <section class=\"panel\"><h2>{bt}</h2><ul class=\"badges\">{held}</ul>{give}</section>\
         <section class=\"panel\"><h2>{rt}</h2>{role_form}</section>\
         <section class=\"panel danger\"><h2>{st}</h2>{suspend_form}</section>\
         <section class=\"panel\"><h2>{lt}</h2>{log}</section>",
        backt = tr(l, "Back to the search", "Retour à la recherche"),
        title = escape(&label(handle.as_deref(), Some(&email), l)),
        nh = tr(l, "Public name", "Nom public"),
        handle = escape(&handle.as_ref().map(|h| format!("@{h}")).unwrap_or_else(|| "—".into())),
        nn = tr(l, "Name", "Nom"),
        name = escape(&name),
        ne = tr(l, "Address", "Adresse"),
        email = escape(&mask_email(&email)),
        nr = tr(l, "Role", "Rôle"),
        role = role_label(&role, l),
        nc = tr(l, "Created", "Créé le"),
        created = when(created),
        np = tr(l, "Public profile", "Profil public"),
        public = if public { tr(l, "On", "Activé") } else { tr(l, "Off", "Désactivé") },
        bt = tr(l, "Badges", "Badges"),
        rt = tr(l, "Role", "Rôle"),
        st = tr(l, "Suspension", "Suspension"),
        lt = tr(l, "Log for this account", "Journal de ce compte"),
    );
    Ok(shell(app, w, Nav::Admin, "/account/admin", tr(l, "Admin", "Administration"), &body))
}

async fn log_rows(app: &Shared, l: Lang, target: Option<Uuid>, limit: i64) -> Result<String> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(OffsetDateTime, Option<Uuid>, Option<String>, Option<String>, Uuid, Option<String>, Option<String>, String, String)> =
        sqlx::query_as(
            "SELECT g.at, g.actor, aa.handle, aa.email, g.target, ta.handle, ta.email, g.action, g.detail
               FROM admin_log g
               LEFT JOIN accounts aa ON aa.id = g.actor
               LEFT JOIN accounts ta ON ta.id = g.target
              WHERE $1::uuid IS NULL OR g.target = $1
              ORDER BY g.at DESC, g.id DESC LIMIT $2",
        )
        .bind(target)
        .bind(limit)
        .fetch_all(&app.db)
        .await?;
    if rows.is_empty() {
        return Ok(format!("<p>{}</p>", tr(l, "Nothing yet.", "Rien pour l'instant.")));
    }
    let items: String = rows
        .into_iter()
        .map(|(at, actor, ah, ae, target, th, te, action, detail)| {
            let who = match actor {
                None => tr(l, "server command line", "ligne de commande du serveur").to_owned(),
                Some(_) => label(ah.as_deref(), ae.as_deref(), l),
            };
            let what = match action.as_str() {
                "badge-grant" => tr(l, "gave the badge", "a donné le badge"),
                "badge-revoke" => tr(l, "took away the badge", "a retiré le badge"),
                "suspend" => tr(l, "suspended", "a suspendu"),
                "restore" => tr(l, "restored", "a réactivé"),
                _ => tr(l, "set the role", "a changé le rôle"),
            };
            format!(
                "<li><time>{at}</time> <strong>{who}</strong> {what} <a href=\"/account/admin/u/{target}\">{tl}</a> {detail}</li>",
                at = when(at),
                who = escape(&who),
                tl = escape(&label(th.as_deref(), te.as_deref(), l)),
                detail = escape(&detail),
            )
        })
        .collect();
    Ok(format!("<ul class=\"admin-list\">{items}</ul>"))
}

/// `GET /account/admin/log`
pub async fn log(State(app): State<Shared>, MaybeWeb(who): MaybeWeb) -> Response {
    let w = match staff(&app, who).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let l = w.lang;
    let rows = match log_rows(&app, l, None, LOG_PAGE).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let body = format!(
        "<p><a href=\"/account/admin\">{b}</a></p><h1>{t}</h1><section class=\"panel\">{rows}</section>",
        b = tr(l, "Back to the search", "Retour à la recherche"),
        t = tr(l, "Action log", "Journal des actions"),
    );
    shell(&app, &w, Nav::Admin, "/account/admin", tr(l, "Action log", "Journal des actions"), &body)
}

/// Common checks of every action: staff with a second step, the form's
/// token, a password proven in the last minutes, and an account that exists.
async fn action_gate(app: &Shared, who: Option<Web>, csrf: &str, id: Uuid) -> std::result::Result<(Web, String), Response> {
    let w = staff(app, who).await?;
    if !w.csrf_ok(csrf) {
        return Err(bad_form(app, w.lang));
    }
    if !w.recent {
        return Err(to_signin(&format!("/account/admin/u/{id}")));
    }
    let role: Option<(String,)> = match sqlx::query_as("SELECT role FROM accounts WHERE id = $1").bind(id).fetch_optional(&app.db).await {
        Ok(r) => r,
        Err(e) => return Err(Error::from(e).into_response()),
    };
    let Some((role,)) = role else { return Err(Error::NotFound.into_response()) };
    Ok((w, role))
}

#[derive(Deserialize)]
pub struct BadgeForm {
    csrf: String,
    badge: String,
    action: String,
}

/// `POST /account/admin/u/{id}/badge`
pub async fn badge(State(app): State<Shared>, MaybeWeb(who): MaybeWeb, Path(id): Path<Uuid>, Form(f): Form<BadgeForm>) -> Response {
    let (w, _) = match action_gate(&app, who, &f.csrf, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let page = format!("/account/admin/u/{id}");
    if !BADGES.iter().any(|b| b.0 == f.badge) {
        return back(&format!("{page}?done=error"));
    }
    let res = match f.action.as_str() {
        "grant" => grant(&app.db, Some(w.account_id), id, &f.badge).await,
        "revoke" => revoke(&app.db, Some(w.account_id), id, &f.badge).await,
        _ => return back(&format!("{page}?done=error")),
    };
    match res {
        Ok(()) => back(&format!("{page}?done=badge")),
        Err(e) => e.into_response(),
    }
}

pub(crate) async fn grant(db: &sqlx::PgPool, actor: Option<Uuid>, id: Uuid, badge: &str) -> Result<()> {
    let n = sqlx::query("INSERT INTO account_badges (account_id, badge) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(id)
        .bind(badge)
        .execute(db)
        .await?
        .rows_affected();
    if n > 0 {
        log_to(db, actor, id, "badge-grant", badge).await?;
    }
    Ok(())
}

pub(crate) async fn revoke(db: &sqlx::PgPool, actor: Option<Uuid>, id: Uuid, badge: &str) -> Result<()> {
    let n = sqlx::query("DELETE FROM account_badges WHERE account_id = $1 AND badge = $2")
        .bind(id)
        .bind(badge)
        .execute(db)
        .await?
        .rows_affected();
    if n > 0 {
        log_to(db, actor, id, "badge-revoke", badge).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct RoleForm {
    csrf: String,
    role: String,
}

/// `POST /account/admin/u/{id}/role`: member or moderator for Raye Team;
/// the owner (`techoraye`) may assign or modify any role including Raye Team (`staff`).
pub async fn role(State(app): State<Shared>, MaybeWeb(who): MaybeWeb, Path(id): Path<Uuid>, Form(f): Form<RoleForm>) -> Response {
    let (w, current) = match action_gate(&app, who, &f.csrf, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let page = format!("/account/admin/u/{id}");
    if id == w.account_id || is_owner(&app.db, id).await {
        return back(&format!("{page}?done=self"));
    }
    let actor_owner = is_owner(&app.db, w.account_id).await;
    if !actor_owner && (current == "staff" || f.role == "staff") {
        return back(&format!("{page}?done=staff"));
    }
    if !ROLES.contains(&f.role.as_str()) {
        return back(&format!("{page}?done=error"));
    }
    match set_role(&app.db, Some(w.account_id), id, &f.role).await {
        Ok(()) => back(&format!("{page}?done=role")),
        Err(e) => e.into_response(),
    }
}

pub(crate) async fn set_role(db: &sqlx::PgPool, actor: Option<Uuid>, id: Uuid, role: &str) -> Result<()> {
    let n = sqlx::query("UPDATE accounts SET role = $2, updated_at = now() WHERE id = $1 AND role <> $2")
        .bind(id)
        .bind(role)
        .execute(db)
        .await?
        .rows_affected();
    if n > 0 {
        log_to(db, actor, id, "role", role).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct SuspendForm {
    csrf: String,
    action: String,
    #[serde(default)]
    reason: String,
}

/// `POST /account/admin/u/{id}/suspend`: suspend or restore.
pub async fn suspend(State(app): State<Shared>, MaybeWeb(who): MaybeWeb, Path(id): Path<Uuid>, Form(f): Form<SuspendForm>) -> Response {
    let (w, current) = match action_gate(&app, who, &f.csrf, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let page = format!("/account/admin/u/{id}");
    if id == w.account_id || is_owner(&app.db, id).await {
        return back(&format!("{page}?done=self"));
    }
    let actor_owner = is_owner(&app.db, w.account_id).await;
    if current == "staff" && !actor_owner {
        return back(&format!("{page}?done=staff"));
    }
    let reason: String = f.reason.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(200).collect();
    let res = match f.action.as_str() {
        "suspend" if !reason.is_empty() => suspend_account(&app, w.account_id, id, &reason, actor_owner).await.map(|_| "suspend"),
        "restore" => restore_account(&app, w.account_id, id).await.map(|_| "restore"),
        _ => return back(&format!("{page}?done=error")),
    };
    match res {
        Ok(done) => back(&format!("{page}?done={done}")),
        Err(e) => e.into_response(),
    }
}

async fn suspend_account(app: &Shared, actor: Uuid, id: Uuid, reason: &str, allow_staff: bool) -> Result<()> {
    let mut tx = app.db.begin().await?;
    let n = sqlx::query(
        "UPDATE accounts SET suspended_at = now(), suspend_reason = $2, updated_at = now()
          WHERE id = $1 AND suspended_at IS NULL AND ($3 OR role <> 'staff')",
    )
    .bind(id)
    .bind(reason)
    .bind(allow_staff)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n > 0 {
        // Signed out everywhere, at once: the website, and every PC.
        sqlx::query("DELETE FROM web_sessions WHERE account_id = $1").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM access_tokens WHERE account_id = $1").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM refresh_tokens WHERE device_id IN (SELECT id FROM devices WHERE account_id = $1)")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO admin_log (actor, target, action, detail) VALUES ($1, $2, 'suspend', $3)")
            .bind(actor)
            .bind(id)
            .bind(reason)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn restore_account(app: &Shared, actor: Uuid, id: Uuid) -> Result<()> {
    let n = sqlx::query(
        "UPDATE accounts SET suspended_at = NULL, suspend_reason = NULL, updated_at = now()
          WHERE id = $1 AND suspended_at IS NOT NULL",
    )
    .bind(id)
    .execute(&app.db)
    .await?
    .rows_affected();
    if n > 0 {
        write_log(app, Some(actor), id, "restore", "").await?;
    }
    Ok(())
}

/// The team's command line: `raye-account-server role set <email> member|moderator|staff`
/// and `role list` (who is staff or moderator). The only way to name staff.
pub async fn role_command(db: &sqlx::PgPool, args: &[String]) -> std::result::Result<String, String> {
    let usage = "usage: role set <email> member|moderator|staff | role list";
    match args {
        [v] if v == "list" => {
            let rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT email, role FROM accounts WHERE role <> 'member' ORDER BY role DESC, email",
            )
            .fetch_all(db)
            .await
            .map_err(|e| e.to_string())?;
            Ok(rows.into_iter().map(|(e, r)| format!("{e}: {r}")).collect::<Vec<_>>().join("\n"))
        }
        [v, email, role] if v == "set" => {
            if !ROLES.contains(&role.as_str()) {
                return Err(format!("unknown role {role}; one of: {}", ROLES.join(", ")));
            }
            let email = email.trim().to_ascii_lowercase();
            let id: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM accounts WHERE email = $1")
                .bind(&email)
                .fetch_optional(db)
                .await
                .map_err(|e| e.to_string())?;
            let Some((id,)) = id else { return Err(format!("no account for {email}")) };
            set_role(db, None, id, role).await.map_err(|e| format!("{e:?}"))?;
            Ok(format!("{email}: {role}"))
        }
        _ => Err(usage.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_never_shown_whole() {
        assert_eq!(mask_email("ana.tremblay@gmail.com"), "a***@g***.com");
        assert_eq!(mask_email("x@example.co.uk"), "x***@e***.uk");
        assert_eq!(mask_email("émile@mail"), "é***@m***");
        assert_eq!(mask_email("broken"), "***");
        for e in ["ana.tremblay@gmail.com", "bob@example.org"] {
            let m = mask_email(e);
            assert!(!m.contains(&e[1..e.find('@').unwrap()]), "{m}");
        }
    }

    #[test]
    fn the_migration_allows_exactly_the_roles_named_here() {
        let sql = include_str!("../migrations/0008_roles_suspension_admin_log.sql");
        assert!(sql.contains("CHECK (role IN ('member', 'moderator', 'staff'))"));
        assert_eq!(ROLES, ["member", "moderator", "staff"]);
    }
}
