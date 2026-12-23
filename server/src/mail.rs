//! The two letters this server sends: "confirm your address" and "reset your
//! password", both from `bonjour@rayelinux.com`.
//!
//! There is no SMTP client here and no password anywhere. Mail leaves through
//! a local submission binary (`/usr/sbin/sendmail -i -f <from> -- <to>`), which is what the
//! lab's relay already offers: no TLS code of our own to get wrong, and no
//! credential to keep in a config file or a repository.
//!
//! With `RAYE_ACCOUNT_SENDMAIL` unset -- the default, and what the tests and
//! a developer's machine get -- nothing is sent. The letter goes to an
//! in-memory outbox instead, so a test can read the link it would have
//! mailed, and a prototype cannot quietly mail a stranger.

use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    /// The plain text, English then French. It is also what the HTML part
    /// is built from, so the two parts can never say different things.
    pub body: String,
    /// The button the HTML part draws for the link of the letter, in English
    /// and French. None: the letter has no link to press (a code, a notice).
    pub action: Option<(&'static str, &'static str)>,
}

/// Where mail goes.
#[derive(Clone, Debug)]
pub enum Mailer {
    /// Kept in memory, nothing leaves the process.
    Outbox,
    /// Handed to a local submission binary, argv only, never a shell.
    Sendmail(std::path::PathBuf),
}

/// A letter that was not sent, for tests and local work. Bounded: a long-run
/// prototype must not grow a list of everyone's reset links in memory.
const OUTBOX_MAX: usize = 50;

#[derive(Default)]
pub struct Outbox(Mutex<Vec<Mail>>);

impl Outbox {
    pub fn push(&self, m: Mail) {
        let mut v = self.0.lock().unwrap();
        if v.len() >= OUTBOX_MAX {
            v.remove(0);
        }
        v.push(m);
    }

    pub fn all(&self) -> Vec<Mail> {
        self.0.lock().unwrap().clone()
    }

    pub fn last_to(&self, address: &str) -> Option<Mail> {
        self.0.lock().unwrap().iter().rev().find(|m| m.to == address).cloned()
    }
}

/// An address is put in a header, so it may not carry a line break or
/// anything that could start another header. `normalize_email` has already
/// refused whitespace and control characters; this is the second door, on the
/// side that actually writes the header.
fn header_safe(s: &str) -> bool {
    !s.is_empty() && s.len() <= 254 && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// An address must name exactly one mailbox: no list separator, no quoted or
/// commented part, no display name.
fn address_safe(s: &str) -> bool {
    header_safe(s) && s.matches('@').count() == 1 && !s.bytes().any(|b| b",;\"()<>[]:\\ ".contains(&b))
}

impl Mailer {
    /// Returns an error only when the local binary could not take the letter.
    /// A caller must not tell the user whether it worked: whether an address
    /// exists is exactly what the answer must not reveal.
    pub fn send(&self, from: &str, m: &Mail, outbox: &Outbox) -> Result<(), String> {
        if !address_safe(&m.to) || !address_safe(from) || !header_safe(&m.subject) {
            return Err("address or subject is not safe for a header".into());
        }
        match self {
            Mailer::Outbox => {
                outbox.push(m.clone());
                Ok(())
            }
            Mailer::Sendmail(path) => {
                use std::io::Write;
                use std::process::{Command, Stdio};
                let letter = m.render(from);
                // The recipient is given on the command line, never read back
                // from the headers. -i: a lone dot in the body is not the end.
                let mut child = Command::new(path)
                    .args(["-i", "-f", from, "--", &m.to])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                child
                    .stdin
                    .take()
                    .ok_or("no stdin")?
                    .write_all(letter.as_bytes())
                    .map_err(|e| e.to_string())?;
                match child.wait().map_err(|e| e.to_string())?.success() {
                    true => Ok(()),
                    false => Err("the submission binary refused the message".into()),
                }
            }
        }
    }
}


/// The logo drawn at the top of every letter, carried inside the message
/// (multipart/related) rather than fetched: a remote image is a beacon that
/// tells a sender when and where a letter was opened, and most clients block
/// it anyway.
const LOGO_CID: &str = "raye-logo@rayelinux.com";

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// French puts a space before : ; ? and !; in HTML it must not break, or the
/// mark lands alone at the start of a line on a phone.
fn nbsp(text: &str, lang: &str) -> String {
    if lang != "fr" {
        return text.to_owned();
    }
    text.replace(" :", "\u{a0}:").replace(" ;", "\u{a0};").replace(" ?", "\u{a0}?").replace(" !", "\u{a0}!")
}

/// One language half of the plain text, drawn as HTML: the paragraph that is
/// only a link becomes the button (and the address under it, for clients
/// that draw no buttons), an indented one becomes the code box, the others
/// stay paragraphs. Built from the text so the two parts always agree.
fn html_half(text: &str, lang: &str, label: Option<&str>) -> String {
    let mut out = format!("<div lang=\"{lang}\" style=\"padding:0 0 8px\">");
    for para in text.trim().split("\n\n") {
        let trimmed = para.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            let link = esc(trimmed);
            if let Some(label) = label {
                out.push_str(&format!(
                    "<p style=\"margin:24px 0\"><a class=\"btn\" href=\"{link}\" style=\"display:inline-block;padding:12px 22px;\
                     background:#7B3CFF;color:#ffffff;font-weight:600;text-decoration:none;border-radius:6px\">{}</a></p>",
                    esc(label)
                ));
            }
            out.push_str(&format!(
                "<p class=\"fine\" style=\"margin:0 0 16px;font-size:13px;color:#6b6873;word-break:break-all\">{}<br><a href=\"{link}\" style=\"color:#6A2FE6\">{link}</a></p>",
                nbsp(if lang == "fr" { "Ou copiez cette adresse dans votre navigateur :" } else { "Or paste this address in your browser:" }, lang)
            ));
        } else if para.starts_with("    ") {
            out.push_str(&format!(
                "<p class=\"code\" style=\"margin:20px 0;padding:14px 18px;font:600 26px/1.2 'Cascadia Mono',Consolas,monospace;\
                 letter-spacing:6px;background:#F1F0F4;color:#141318;border-radius:8px;text-align:center\">{}</p>",
                esc(trimmed)
            ));
        } else {
            let joined = trimmed.lines().map(str::trim).collect::<Vec<_>>().join(" ");
            out.push_str(&format!("<p style=\"margin:0 0 14px\">{}</p>", nbsp(&esc(&joined), lang)));
        }
        // a line break between paragraphs keeps every line of the part far
        // under the 998 octets an 8bit body may carry
        out.push('\n');
    }
    out.push_str("</div>");
    out
}

impl Mail {
    /// The HTML part: light by default, dark where the reader's client asks
    /// for it, one column that fits a phone, no script, no remote content.
    pub fn html(&self) -> String {
        let (first, second) = match self.body.split_once("\n--\n") {
            Some((a, b)) => (a, b),
            None => (self.body.as_str(), ""),
        };
        // Every letter starts in English, except one written in French only.
        let first_lang = if first.trim_start().starts_with("Bonjour") { "fr" } else { "en" };
        let label_of = |lang: &str| match self.action {
            Some((e, f)) => Some(if lang == "fr" { f } else { e }),
            None => None,
        };
        let second_lang = if first_lang == "fr" { "en" } else { "fr" };
        let fr_html = if second.trim().is_empty() {
            String::new()
        } else {
            format!(
                "<hr style=\"border:0;border-top:1px solid #E4E2E8;margin:24px 0\">{}",
                html_half(second, second_lang, label_of(second_lang))
            )
        };
        let (en, label_en) = (first, label_of(first_lang));
        format!(
            "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
             <meta name=\"color-scheme\" content=\"light dark\"><meta name=\"supported-color-schemes\" content=\"light dark\">\n\
             <title>{title}</title>\n<style>\n\
             @media (prefers-color-scheme: dark) {{\n\
             body, .page {{ background:#100F13 !important; }}\n\
             .card {{ background:#1B1A20 !important; color:#F1F0F4 !important; border-color:#2A2930 !important; }}\n\
             .fine, .foot {{ color:#B5B3BC !important; }}\n\
             .fine a {{ color:#B48CFF !important; }}\n\
             .code {{ background:#26252C !important; color:#F1F0F4 !important; }}\n\
             hr {{ border-top-color:#2A2930 !important; }}\n\
             }}\n</style></head>\n\
             <body style=\"margin:0;padding:0;background:#F4F3F6\">\n\
             <table role=\"presentation\" class=\"page\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"background:#F4F3F6\"><tr><td align=\"center\" style=\"padding:32px 16px\">\n\
             <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"max-width:560px\">\n\
             <tr><td style=\"padding:0 4px 18px;font:600 16px/1 Inter,'Segoe UI',Roboto,Arial,sans-serif;color:#7B3CFF\">\
             <img src=\"cid:{LOGO_CID}\" width=\"28\" height=\"28\" alt=\"\" style=\"vertical-align:middle;margin-right:10px;border:0\">\
             <span style=\"vertical-align:middle\">Raye</span></td></tr>\n\
             <tr><td class=\"card\" style=\"padding:32px 32px 18px;background:#ffffff;color:#141318;border:1px solid #E4E2E8;border-radius:10px;\
             font:15px/1.55 Inter,'Segoe UI',Roboto,Arial,sans-serif\">\n{en_html}\n{fr_html}\n</td></tr>\n\
             <tr><td class=\"foot\" style=\"padding:18px 4px;font:12px/1.5 Inter,'Segoe UI',Roboto,Arial,sans-serif;color:#6b6873\">\
             Raye Linux &middot; rayelinux.com<br>\
             Raye never asks for your password in a message. &middot; Raye ne demande jamais votre mot de passe par message.</td></tr>\n\
             </table></td></tr></table>\n</body></html>\n",
            title = esc(&self.subject),
            en_html = html_half(en, first_lang, label_en),
        )
    }

    /// The whole message as handed to the submission binary: plain text and
    /// HTML as alternatives, the logo inside. 8bit parts, short lines.
    pub fn render(&self, from: &str) -> String {
        use base64::Engine;
        // The boundaries are fixed strings no part can contain: the text is
        // ours, and the HTML and base64 alphabets have no "=_".
        let alt = "=_raye_alt_7f3c";
        let rel = "=_raye_rel_7f3c";
        let logo = base64::engine::general_purpose::STANDARD.encode(crate::pages::LOGO);
        let logo = logo.as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\r\n");
        let crlf = |s: &str| s.replace("\r\n", "\n").replace('\n', "\r\n");
        format!(
            "From: Raye <{from}>\r\nTo: {to}\r\nSubject: {subject}\r\n\
             MIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\n\
             Content-Type: multipart/alternative; boundary=\"{alt}\"\r\n\r\n\
             --{alt}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{text}\r\n\
             --{alt}\r\nContent-Type: multipart/related; boundary=\"{rel}\"\r\n\r\n\
             --{rel}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{html}\r\n\
             --{rel}\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\
             Content-ID: <{LOGO_CID}>\r\nContent-Disposition: inline; filename=\"raye.png\"\r\n\r\n{logo}\r\n\
             --{rel}--\r\n--{alt}--\r\n",
            to = self.to,
            subject = encode_subject(&self.subject),
            text = crlf(&self.body),
            html = crlf(&self.html()),
        )
    }
}

/// A subject with accents goes out as an RFC 2047 encoded word, so an old
/// relay cannot mangle it; a plain one is left readable.
fn encode_subject(s: &str) -> String {
    use base64::Engine;
    if s.is_ascii() {
        s.to_owned()
    } else {
        format!("=?utf-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(s))
    }
}

/// English and French in one letter: the server does not know which the
/// reader prefers once the browser is gone, and guessing wrong on a password
/// reset is worse than two short paragraphs.
pub fn verify_email_letter(link: &str) -> Mail {
    Mail {
        to: String::new(),
        action: Some(("Confirm my address", "Confirmer mon adresse")),
        subject: "Confirm your email address - Confirmez votre adresse".into(),
        body: format!(
            "Hello,\n\n\
             Open this link to confirm this address belongs to your Raye account:\n\n\
             {link}\n\n\
             The link works once and stops working in 24 hours. If you did not\n\
             ask for this, you can ignore this message -- nothing changes.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Ouvrez ce lien pour confirmer que cette adresse est bien celle de\n\
             votre compte Raye :\n\n\
             {link}\n\n\
             Le lien fonctionne une seule fois et expire dans 24 heures. Si vous\n\
             n'avez rien demandé, ignorez ce message : rien ne change.\n"
        ),
    }
}

/// The letter that tells the author of a review the team replied. `lang` is
/// "en" or "fr" when the website knows which language the author writes in;
/// without it both languages go out, as in every other letter.
pub fn review_reply_letter(name: &str, reply: &str, link_en: &str, link_fr: &str, lang: Option<&str>) -> Mail {
    let quoted = quote_reply(reply);
    let en = format!(
        "Hello {name},\n\n\
         The Raye team replied to your review of Raye Linux:\n\n\
         {quoted}\n\n\
         You can read it under your review:\n\n\
         {link_en}\n\n\
         This is an automatic message and replies to it are not read. You get it because you\n\
         left a review while signed in with your Raye account. The website that shows the\n\
         reviews never sees this address.\n"
    );
    let fr = format!(
        "Bonjour {name},\n\n\
         L'équipe Raye a répondu à votre avis sur Raye Linux :\n\n\
         {quoted}\n\n\
         Vous pouvez le lire sous votre avis :\n\n\
         {link_fr}\n\n\
         Ce message est automatique et les réponses ne sont pas lues. Vous le recevez parce que\n\
         vous avez laissé un avis en étant connecté avec votre compte Raye. Le site qui affiche\n\
         les avis ne voit jamais cette adresse.\n"
    );
    let (subject, body) = match lang {
        Some("fr") => ("L'équipe Raye a répondu à votre avis".to_owned(), fr),
        Some(_) => ("The Raye team replied to your review".to_owned(), en),
        None => (
            "The Raye team replied to your review - L'équipe Raye a répondu à votre avis".to_owned(),
            format!("{en}\n--\n\n{fr}"),
        ),
    };
    Mail { to: String::new(), subject, body, action: Some(("See the reply", "Voir la réponse")) }
}

/// The reply as a quotation. Whatever the team wrote stays text: it cannot
/// start the other language half ("--"), become a button (a line starting
/// with a link) or the code box (an indented line).
fn quote_reply(reply: &str) -> String {
    let paras: Vec<String> = reply
        .replace('\r', "")
        .split("\n\n")
        .map(|p| {
            p.lines()
                .map(|l| if l.trim().chars().all(|c| c == '-') { "\u{2014}".to_owned() } else { l.trim().to_owned() })
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|p| !p.is_empty())
        .collect();
    let n = paras.len();
    paras
        .into_iter()
        .enumerate()
        .map(|(i, p)| format!("{}{p}{}", if i == 0 { "\u{201c}" } else { "" }, if i + 1 == n { "\u{201d}" } else { "" }))
        .collect::<Vec<_>>()
        .join("\n\n")
}

pub fn reset_password_letter(link: &str) -> Mail {
    Mail {
        to: String::new(),
        action: Some(("Choose a new password", "Choisir un nouveau mot de passe")),
        subject: "Reset your Raye password - Réinitialiser votre mot de passe".into(),
        body: format!(
            "Hello,\n\n\
             Open this link to choose a new password for your Raye account:\n\n\
             {link}\n\n\
             The link works once and stops working in 30 minutes. Every PC signed\n\
             in to the account will ask you to sign in again afterwards.\n\n\
             If you did not ask for this, ignore this message: your password has\n\
             not changed, and nobody learned anything about your account.\n\n\
             Raye never asks for your password inside an application.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Ouvrez ce lien pour choisir un nouveau mot de passe :\n\n\
             {link}\n\n\
             Le lien fonctionne une seule fois et expire dans 30 minutes. Chaque PC\n\
             connecté au compte vous demandera ensuite de vous reconnecter.\n\n\
             Si vous n'avez rien demandé, ignorez ce message : votre mot de passe\n\
             n'a pas changé.\n\n\
             Raye ne demande jamais ce mot de passe dans une application.\n"
        ),
    }
}

pub fn confirm_signup_letter(link: &str) -> Mail {
    Mail {
        to: String::new(),
        action: Some(("Finish creating my account", "Terminer la création de mon compte")),
        subject: "Finish creating your Raye account - Terminez la création de votre compte".into(),
        body: format!(
            "Hello,\n\n\
             Open this link to finish creating your Raye account:\n\n\
             {link}\n\n\
             The link works once and stops working in 24 hours. Whoever filled in\n\
             the sign-up form chose the password. If that wasn't you, don't open\n\
             the link: ignore this message and no account is made.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Ouvrez ce lien pour terminer la création de votre compte Raye :\n\n\
             {link}\n\n\
             Le lien fonctionne une seule fois et expire dans 24 heures. La personne\n\
             qui a rempli le formulaire a choisi le mot de passe. Si ce n'était pas\n\
             vous, n'ouvrez pas le lien : ignorez ce message, aucun compte n'est créé.\n"
        ),
    }
}

pub fn sign_in_code_letter(code: &str) -> Mail {
    Mail {
        to: String::new(),
        action: None,
        subject: "Your Raye sign-in code - Votre code de connexion Raye".into(),
        body: format!(
            "Hello,\n\n\
             Your code to sign in to your Raye account is:\n\n    {code}\n\n\
             It works once, for 10 minutes. If you are not signing in right now,\n\
             someone has your password: change it from the sign-in page with\n\
             \"Forgot your password?\". Never give this code to anyone.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Votre code pour vous connecter à votre compte Raye :\n\n    {code}\n\n\
             Il fonctionne une seule fois, pendant 10 minutes. Si vous n'êtes pas\n\
             en train de vous connecter, quelqu'un connaît votre mot de passe :\n\
             changez-le depuis la page de connexion avec \"Mot de passe oublié ?\".\n\
             Ne donnez jamais ce code à personne.\n"
        ),
    }
}

/// Sent when a reset is started with the authenticator app or a passkey,
/// which needs no mailbox: the owner hears of it anyway.
pub fn reset_started_letter() -> Mail {
    Mail {
        to: String::new(),
        action: None,
        subject: "A password reset was started - Réinitialisation du mot de passe".into(),
        body: "Hello,\n\n\
             Someone proved they are you with your authenticator app or a passkey\n\
             and is choosing a new password for your Raye account.\n\n\
             If it wasn't you, your phone or passkey may be in someone else's hands:\n\
             reset your password from the sign-in page, then remove that device\n\
             from Security on account.rayelinux.com.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Quelqu'un a prouvé être vous avec votre application d'authentification\n\
             ou une clé d'accès, et choisit un nouveau mot de passe pour votre\n\
             compte Raye.\n\n\
             Si ce n'était pas vous, réinitialisez votre mot de\n\
             passe depuis la page de connexion, puis retirez cet appareil dans\n\
             Sécurité sur account.rayelinux.com.\n"
            .into(),
    }
}

/// Sent when the security questions are changed on the website: the owner
/// hears of it, whoever made the change.
pub fn questions_changed_letter() -> Mail {
    Mail {
        to: String::new(),
        action: None,
        subject: "Your security questions were changed - Vos questions de sécurité ont été changées".into(),
        body: "Hello,\n\n\
             The security questions of your Raye account were just changed.\n\
             Your Raye PCs will ask the new ones.\n\n\
             If it wasn't you, change your password from Security on\n\
             account.rayelinux.com, then set your questions again.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Les questions de sécurité de votre compte Raye viennent d'être\n\
             changées. Vos PC Raye poseront les nouvelles.\n\n\
             Si ce n'était pas vous, changez votre mot de passe dans Sécurité sur\n\
             account.rayelinux.com, puis choisissez de nouveau vos questions.\n"
            .into(),
    }
}

/// The code that proves the new address belongs to the person moving to it.
pub fn email_change_code_letter(code: &str) -> Mail {
    Mail {
        to: String::new(),
        action: None,
        subject: "Confirm your new email address - Confirmez votre nouvelle adresse".into(),
        body: format!(
            "Hello,\n\n\
             Your code to use this address for your Raye account is:\n\n    {code}\n\n\
             It works once, for 15 minutes. If you did not ask for this, ignore\n\
             this message: nothing changes.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Votre code pour utiliser cette adresse avec votre compte Raye :\n\n    {code}\n\n\
             Il fonctionne une seule fois, pendant 15 minutes. Si vous n'avez rien\n\
             demandé, ignorez ce message : rien ne change.\n"
        ),
    }
}

/// To the current address, when a change is asked for.
pub fn email_change_asked_letter(new: &str) -> Mail {
    Mail {
        to: String::new(),
        action: None,
        subject: "A change of email address was asked - Changement d'adresse demandé".into(),
        body: format!(
            "Hello,\n\n\
             Someone with your password asked to move your Raye account to\n\
             {new}\n\n\
             If it wasn't you, reset your password from the sign-in page with\n\
             \"Forgot your password?\". That cancels the change.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Une personne qui connaît votre mot de passe a demandé à déplacer\n\
             votre compte Raye vers\n\
             {new}\n\n\
             Si ce n'était pas vous, réinitialisez votre mot de passe depuis la\n\
             page de connexion avec \"Mot de passe oublié ?\". Le changement sera\n\
             annulé.\n"
        ),
    }
}

/// To the current address, once the account has moved.
pub fn email_changed_letter(new: &str) -> Mail {
    Mail {
        to: String::new(),
        action: None,
        subject: "Your email address was changed - Votre adresse a été changée".into(),
        body: format!(
            "Hello,\n\n\
             Your Raye account now uses this address instead of this one:\n\
             {new}\n\n\
             If it wasn't you, ask for help at once: #development on\n\
             discord.gg/rayelinux.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Votre compte Raye utilise maintenant cette adresse à la place de\n\
             celle-ci :\n\
             {new}\n\n\
             Si ce n'était pas vous, demandez vite de l'aide : #development sur\n\
             discord.gg/rayelinux.\n"
        ),
    }
}

/// Sent instead of the code when the new address already has an account, so
/// whoever asked learns nothing.
pub fn email_change_taken_letter() -> Mail {
    Mail {
        to: String::new(),
        action: None,
        subject: "You already have a Raye account - Vous avez déjà un compte Raye".into(),
        body: "Hello,\n\n\
             Someone asked to move another Raye account to this address. It already\n\
             has an account, so nothing changed. You can ignore this message.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Une personne a demandé à déplacer un autre compte Raye vers cette\n\
             adresse. Elle a déjà un compte, donc rien n'a changé. Vous pouvez\n\
             ignorer ce message.\n"
            .into(),
    }
}

/// Sent instead of a confirmation when the address already has an account,
/// so the sign-up page can say the same thing in both cases.
pub fn invite_letter(link: &str, invited_by: &str) -> Mail {
    Mail {
        to: String::new(),
        action: Some(("Create my Raye account", "Créer mon compte Raye")),
        subject: "You are invited to the Raye Team - Invitation dans l'équipe Raye".into(),
        body: format!(
            "Hello,\n\n\
             {invited_by} invited you to create your Raye account, the one you use\n\
             with the Raye Team. Open this link, choose a name and a password, and\n\
             you are signed in right away:\n\n\
             {link}\n\n\
             The link works once and stops working in 7 days. If you did not\n\
             expect this, ignore this message: nothing is created.\n\n\
             --\n\n\
             Bonjour,\n\n\
             {invited_by} vous invite à créer votre compte Raye, celui qui sert dans\n\
             l'équipe Raye. Ouvrez ce lien, choisissez un nom et un mot de passe,\n\
             et vous êtes connecté tout de suite :\n\n\
             {link}\n\n\
             Le lien fonctionne une seule fois et expire dans 7 jours. Si vous ne\n\
             l'attendiez pas, ignorez ce message : rien n'est créé.\n"
        ),
    }
}

pub fn already_registered_letter(reset_link: &str) -> Mail {
    Mail {
        to: String::new(),
        action: Some(("Choose a new password", "Choisir un nouveau mot de passe")),
        subject: "You already have a Raye account - Vous avez déjà un compte Raye".into(),
        body: format!(
            "Hello,\n\n\
             Someone tried to create a Raye account with this address. There is\n\
             already one. Sign in with it, or choose a new password here:\n\n\
             {reset_link}\n\n\
             If it wasn't you, ignore this message: nothing changed.\n\n\
             --\n\n\
             Bonjour,\n\n\
             Quelqu'un a essayé de créer un compte Raye avec cette adresse. Il en\n\
             existe déjà un. Connectez-vous avec, ou choisissez un nouveau mot de\n\
             passe ici :\n\n\
             {reset_link}\n\n\
             Si ce n'était pas vous, ignorez ce message : rien n'a changé.\n"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_outbox_keeps_the_last_letter_for_an_address() {
        let o = Outbox::default();
        let m = Mailer::Outbox;
        for i in 0..3 {
            let mut mail = verify_email_letter(&format!("https://x/verify-email?token=t{i}"));
            mail.to = "ana@example.com".into();
            m.send("bonjour@rayelinux.com", &mail, &o).unwrap();
        }
        assert!(o.last_to("ana@example.com").unwrap().body.contains("token=t2"));
        assert!(o.last_to("nobody@example.com").is_none());
        assert_eq!(o.all().len(), 3);
    }

    #[test]
    fn french_punctuation_never_starts_a_line_in_html() {
        let html = verify_email_letter("https://x/verify-email?token=t").html();
        let fr = &html[html.find("lang=\"fr\"").expect("a French half")..];
        for mark in [" :", " ?", " !", " ;"] {
            assert!(!fr.contains(mark), "a breakable space before {mark:?} in the French half");
        }
        assert!(fr.contains("navigateur\u{a0}:"));
    }

    #[test]
    fn the_outbox_is_bounded() {
        let o = Outbox::default();
        for i in 0..OUTBOX_MAX + 20 {
            o.push(Mail { to: format!("{i}@x.test"), subject: String::new(), body: String::new(), action: None });
        }
        assert_eq!(o.all().len(), OUTBOX_MAX);
        // The oldest went, the newest stayed.
        assert!(o.last_to("0@x.test").is_none());
        assert!(o.last_to(&format!("{}@x.test", OUTBOX_MAX + 19)).is_some());
    }

    #[test]
    fn an_address_cannot_smuggle_a_header() {
        let o = Outbox::default();
        let m = Mailer::Outbox;
        let mut mail = verify_email_letter("https://x/verify-email?token=t");
        mail.to = "ana@example.com\r\nBcc: thief@example.net".into();
        assert!(m.send("bonjour@rayelinux.com", &mail, &o).is_err());
        assert!(o.all().is_empty(), "nothing was queued");
        mail.to = "ana@example.com".into();
        assert!(m.send("bonjour@rayelinux.com\nX: y", &mail, &o).is_err(), "the sender too");
        mail.subject = "hi\r\nBcc: thief@example.net".into();
        assert!(m.send("bonjour@rayelinux.com", &mail, &o).is_err(), "and the subject");
    }

    #[test]
    fn one_letter_goes_to_one_address() {
        let o = Outbox::default();
        let m = Mailer::Outbox;
        let mut mail = verify_email_letter("https://x/verify-email?token=t");
        for to in ["a@x.com,b@y.com", "a@x.com;b@y.com", "\"a\" <a@x.com>", "a@x.com (b@y.com)"] {
            mail.to = to.into();
            assert!(m.send("bonjour@rayelinux.com", &mail, &o).is_err(), "{to}");
        }
        assert!(o.all().is_empty());
    }

    #[test]
    fn both_letters_carry_the_link_in_both_languages() {
        for mail in [
            verify_email_letter("https://a/x?token=K"),
            reset_password_letter("https://a/x?token=K"),
            confirm_signup_letter("https://a/x?token=K"),
            already_registered_letter("https://a/x?token=K"),
        ] {
            assert_eq!(mail.body.matches("https://a/x?token=K").count(), 2, "once per language");
            assert!(mail.body.contains("Hello,") && mail.body.contains("Bonjour,"));
            // Someone who did not ask for this must be told that ignoring it
            // is safe -- otherwise the letter reads like a break-in.
            assert!(mail.body.contains("ignore this message"), "{}", mail.subject);
            assert!(mail.body.contains("ignorez ce message"), "{}", mail.subject);
        }
    }

    /// Point 75c: every letter has an HTML part in Raye's colours with a real
    /// button for its link, works in dark mode and on a phone, carries its
    /// logo inside, and the plain text stays as the alternative.
    #[test]
    fn every_letter_is_a_designed_html_letter_with_a_text_fallback() {
        for mail in [
            verify_email_letter("https://a/x?token=K&n=1"),
            reset_password_letter("https://a/x?token=K&n=1"),
            confirm_signup_letter("https://a/x?token=K&n=1"),
            already_registered_letter("https://a/x?token=K&n=1"),
            sign_in_code_letter("482913"),
            reset_started_letter(),
        ] {
            let html = mail.html();
            assert!(html.contains("lang=\"en\"") && html.contains("lang=\"fr\""), "{}", mail.subject);
            assert!(html.contains("prefers-color-scheme: dark"), "dark mode");
            assert!(html.contains("name=\"viewport\"") && html.contains("max-width:560px"), "phone width");
            assert!(html.contains("cid:raye-logo@rayelinux.com"), "logo carried inside");
            assert!(!html.contains("<script") && !html.contains("src=\"http"), "no script, no remote image");
            if let Some((en, fr)) = mail.action {
                assert!(html.contains(&format!(">{en}</a>")) && html.contains(&format!(">{fr}</a>")), "button");
                // escaped once, as an attribute should be
                assert_eq!(html.matches("href=\"https://a/x?token=K&amp;n=1\"").count(), 4, "button + address, per language");
            }
            let raw = mail.render("bonjour@rayelinux.com");
            assert!(raw.contains("multipart/alternative") && raw.contains("Content-Type: text/plain; charset=utf-8"));
            assert!(raw.contains("Content-Type: text/html; charset=utf-8") && raw.contains("Content-ID: <raye-logo@rayelinux.com>"));
            assert!(raw.split("\r\n").all(|l| l.len() <= 998), "{}: a line too long for SMTP", mail.subject);
            assert!(raw.find("text/plain").unwrap() < raw.find("text/html").unwrap(), "the richest part comes last");
        }
        let code = sign_in_code_letter("482913").html();
        assert!(code.contains("class=\"code\"") && code.contains(">482913</p>"), "the code is drawn as a code");
    }

    #[test]
    fn the_french_half_is_written_with_its_accents() {
        for mail in [verify_email_letter("https://a"), reset_password_letter("https://a"), sign_in_code_letter("1"), already_registered_letter("https://a"), invite_letter("https://a", "techoraye")] {
            for bad in ["demande,", "deja", " a personne", "connecte au", "Mot de passe oublie ?", "n'etait"] {
                assert!(!mail.body.contains(bad), "{}: {bad}", mail.subject);
            }
        }
        let raw = reset_password_letter("https://a").render("bonjour@rayelinux.com");
        assert!(raw.contains("Subject: =?utf-8?B?"), "an accented subject is encoded");
    }
}
