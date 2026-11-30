//! The sign-in pages woven shows in a tab. Plain HTML from the server, one
//! stylesheet, and one small script for passkeys.

use axum::http::header;
use axum::response::{Html, IntoResponse, Response};

/// Nothing inline: the stylesheet and the script come from the server itself,
/// forms post only to it, and no other site can frame the pages.
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// woven's knot and wordmark lockup in the page's ink, matching the sign-in code mail.
const MARK: &str = r##"<div class="mark" role="img" aria-label="woven"><svg aria-hidden="true" viewBox="17.48 25.48 85.04 85.04"><defs><mask id="under" maskUnits="userSpaceOnUse" x="0" y="0" width="120" height="120"><rect width="120" height="120" fill="#FFFFFF"/><path d="M63.346 74.677C64.416 74.599 65.482 74.482 66.539 74.329S68.642 73.984 69.675 73.758S71.727 73.268 72.728 72.971S74.711 72.342 75.671 71.977S77.569 71.215 78.48 70.787S80.276 69.902 81.13 69.416S82.809 68.416 83.6 67.877S85.147 66.774 85.868 66.189S87.271 64.996 87.916 64.371" fill="none" stroke="#000000" stroke-width="21.0"/><path d="M47.348 58.559C46.881 59.525 46.449 60.507 46.054 61.498S45.3 63.492 44.98 64.5S44.378 66.522 44.135 67.537S43.688 69.57 43.524 70.583S43.235 72.608 43.15 73.61S43.019 75.609 43.013 76.591S43.039 78.545 43.111 79.499S43.292 81.391 43.439 82.307S43.769 84.12 43.989 84.99" fill="none" stroke="#000000" stroke-width="21.0"/><path d="M69.306 52.764C68.702 51.876 68.069 51.011 67.408 50.173S66.058 48.524 65.345 47.742S63.895 46.21 63.137 45.492S61.6 44.089 60.805 43.44S59.196 42.177 58.37 41.602S56.705 40.49 55.857 39.993S54.152 39.039 53.29 38.624S51.561 37.835 50.694 37.504S48.959 36.884 48.095 36.639" fill="none" stroke="#000000" stroke-width="21.0"/></mask></defs><g mask="url(#under)"><path d="M58.883 74.786C59.943 74.812 61.025 74.801 62.093 74.752S64.227 74.616 65.285 74.493S67.394 74.209 68.432 74.012S70.497 73.582 71.507 73.314S73.51 72.743 74.483 72.407S76.409 71.702 77.337 71.302S79.168 70.471 80.042 70.011S81.764 69.062 82.578 68.547S84.175 67.492 84.923 66.928S86.383 65.778 87.057 65.172S88.369 63.94 88.965 63.299S90.117 61.999 90.63 61.329S91.605 59.988 92.029 59.304S92.832 57.926 93.167 57.228S93.793 55.829 94.038 55.127S94.482 53.722 94.635 53.023S94.896 51.628 94.957 50.94S95.034 49.572 95.003 48.903S94.898 47.577 94.777 46.935S94.492 45.667 94.283 45.06S93.823 43.865 93.529 43.3S92.9 42.192 92.525 41.675S91.735 40.669 91.283 40.208S90.342 39.315 89.818 38.915S88.735 38.148 88.145 37.815S86.934 37.183 86.284 36.922S84.957 36.436 84.254 36.25S82.824 35.917 82.076 35.81S80.559 35.637 79.773 35.612S78.184 35.602 77.369 35.66S75.724 35.819 74.887 35.961S73.203 36.289 72.353 36.516S70.647 37.012 69.791 37.323S68.08 37.986 67.228 38.38S65.528 39.207 64.687 39.68S63.015 40.666 62.194 41.216S60.565 42.355 59.772 42.978S58.202 44.26 57.444 44.951S55.948 46.368 55.232 47.122S53.823 48.662 53.156 49.474S51.847 51.124 51.235 51.986S50.038 53.734 49.485 54.64S48.402 56.487 47.91 57.437S46.96 59.353 46.538 60.331S45.73 62.299 45.382 63.296S44.721 65.3 44.448 66.308S43.941 68.329 43.745 69.339S43.393 71.359 43.276 72.363S43.08 74.364 43.041 75.352S43.002 77.317 43.041 78.28S43.156 80.191 43.271 81.12S43.536 82.959 43.724 83.846S44.135 85.598 44.393 86.435S44.942 88.082 45.266 88.862S45.94 90.377 46.321 91.086S47.112 92.47 47.549 93.109S48.448 94.351 48.934 94.914S49.928 96.001 50.457 96.483S51.535 97.406 52.1 97.804S53.246 98.554 53.841 98.862S55.042 99.434 55.658 99.65S56.899 100.037 57.529 100.16S58.794 100.359 59.43 100.387S60.704 100.396 61.339 100.33S62.606 100.149 63.231 99.988S64.475 99.619 65.083 99.365S66.289 98.812 66.872 98.467S68.025 97.734 68.576 97.302S69.661 96.395 70.173 95.879S71.176 94.808 71.643 94.213S72.552 92.986 72.966 92.318S73.769 90.947 74.126 90.211S74.812 88.708 75.107 87.912S75.665 86.29 75.894 85.44S76.317 83.715 76.475 82.818S76.757 81.004 76.842 80.07S76.976 78.184 76.986 77.219S76.968 75.278 76.902 74.292S76.731 72.312 76.588 71.314S76.262 69.313 76.042 68.311S75.564 66.307 75.268 65.31S74.64 63.32 74.27 62.336S73.495 60.377 73.055 59.416S72.14 57.505 71.632 56.574S70.574 54.712 69.997 53.811S68.813 52.031 68.177 51.176S66.876 49.493 66.186 48.692S64.782 47.119 64.045 46.378S62.549 44.928 61.771 44.253S60.198 42.938 59.388 42.335S57.752 41.165 56.916 40.637S55.234 39.621 54.381 39.173S52.668 38.318 51.807 37.952S50.081 37.263 49.218 36.981S47.496 36.462 46.642 36.266S44.941 35.919 44.104 35.809S42.455 35.635 41.65 35.611S40.056 35.604 39.284 35.662S37.759 35.82 37.029 35.959S35.59 36.277 34.908 36.494S33.57 36.966 32.943 37.256S31.72 37.874 31.156 38.235S30.061 38.989 29.565 39.414S28.61 40.296 28.188 40.78S27.383 41.776 27.04 42.313S26.396 43.412 26.136 43.995S25.659 45.182 25.486 45.804S25.183 47.066 25.099 47.719S24.976 49.041 24.982 49.718S25.041 51.083 25.14 51.776S25.383 53.169 25.573 53.87S26 55.275 26.281 55.976S26.889 57.377 27.26 58.07S28.047 59.451 28.505 60.128S29.464 61.473 30.006 62.127S31.132 63.421 31.753 64.044S33.036 65.274 33.733 65.859S35.164 67.009 35.93 67.551S37.497 68.609 38.327 69.101S40.017 70.056 40.904 70.492S42.704 71.333 43.64 71.708S45.535 72.427 46.513 72.738S48.488 73.326 49.5 73.568S51.537 74.019 52.574 74.19S54.657 74.499 55.711 74.598S57.823 74.76 58.883 74.786Z" fill="none" stroke="currentColor" stroke-width="12" stroke-linejoin="round"/></g><g><path d="M58.883 74.786C59.943 74.812 61.025 74.801 62.093 74.752S64.227 74.616 65.285 74.493S67.394 74.209 68.432 74.012S70.497 73.582 71.507 73.314S73.51 72.743 74.483 72.407S76.409 71.702 77.337 71.302S79.168 70.471 80.042 70.011S81.764 69.062 82.578 68.547S84.175 67.492 84.923 66.928S86.383 65.778 87.057 65.172S88.369 63.94 88.965 63.299S90.117 61.999 90.63 61.329" fill="none" stroke="currentColor" stroke-width="12"/><path d="M49.485 54.64C48.932 55.546 48.402 56.487 47.91 57.437S46.96 59.353 46.538 60.331S45.73 62.299 45.382 63.296S44.721 65.3 44.448 66.308S43.941 68.329 43.745 69.339S43.393 71.359 43.276 72.363S43.08 74.364 43.041 75.352S43.002 77.317 43.041 78.28S43.156 80.191 43.271 81.12S43.536 82.959 43.724 83.846S44.135 85.598 44.393 86.435S44.942 88.082 45.266 88.862" fill="none" stroke="currentColor" stroke-width="12"/><path d="M71.632 56.574C71.124 55.643 70.574 54.712 69.997 53.811S68.813 52.031 68.177 51.176S66.876 49.493 66.186 48.692S64.782 47.119 64.045 46.378S62.549 44.928 61.771 44.253S60.198 42.938 59.388 42.335S57.752 41.165 56.916 40.637S55.234 39.621 54.381 39.173S52.668 38.318 51.807 37.952S50.081 37.263 49.218 36.981S47.496 36.462 46.642 36.266S44.941 35.919 44.104 35.809" fill="none" stroke="currentColor" stroke-width="12"/></g></svg><span translate="no">woven</span></div>"##;

/// Google's "G", in Google's colours, as Google's sign-in branding asks the button to carry it.
const GOOGLE_G: &str = r##"<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>"##;

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn page(title: &str, head: &str, body: &str) -> Response {
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="no-referrer">
{head}<title>{title} · woven</title>
<link rel="stylesheet" href="/sign-in.css">
<script src="/sign-in.js" defer></script>
</head>
<body>
<main>
{MARK}
<h1>{title}</h1>
{body}
</main>
</body>
</html>
"#
    );
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(html),
    )
        .into_response()
}

fn alert(error: Option<&str>) -> String {
    error
        .map(|error| format!(r#"<p class="error" role="alert">{}</p>"#, escape(error)))
        .unwrap_or_default()
}

/// The first page. `google` draws Google's button, for a server with a Google client.
pub fn email(hint: Option<&str>, error: Option<&str>, google: bool) -> Response {
    // A link, not a form: `form-action 'self'` would stop a form's redirect on to Google.
    let google = if google {
        format!(
            r#"<div class="actions"><a class="button quiet google" href="/authorize/google/start">{GOOGLE_G}Continue with Google</a></div>
"#
        )
    } else {
        String::new()
    };
    page(
        "Sign in to woven",
        "",
        &format!(
            r#"<p>Sync your browser between your devices. Enter your email, and we'll send you a code.</p>
{}
<form method="post" action="/authorize/email">
<input name="email" type="email" autocomplete="email webauthn" required autofocus placeholder="you@example.com" value="{}" aria-label="Email">
<button>Continue</button>
</form>
<p class="error" id="passkey-error" role="alert" hidden></p>
{google}<form><button type="button" class="quiet" data-passkey="login">Use a passkey</button></form>"#,
            alert(error),
            escape(hint.unwrap_or_default())
        ),
    )
}

pub struct Code<'a> {
    pub email: &'a str,
    /// Until the code expires, rounded up: 0 once it has.
    pub minutes: i64,
    /// Whether the one new code a sign-in may ask for is still unsent.
    pub resend: bool,
    /// Said once a new code is sent.
    pub note: Option<&'a str>,
    /// Whether the code links a Google account to the address.
    pub linking: bool,
    pub error: Option<&'a str>,
}

pub fn code(sent: Code) -> Response {
    let expires = match sent.minutes {
        ..=0 => "It has expired.".to_owned(),
        1 => "It expires in 1 minute.".to_owned(),
        minutes => format!("It expires in {minutes} minutes."),
    };
    let note = sent
        .note
        .map(|note| format!(r#"<p class="note" role="status">{}</p>"#, escape(note)))
        .unwrap_or_default();
    let resend = if sent.resend {
        r#"<form method="post" action="/authorize/send-code"><button class="link">Send a new code</button></form>"#
    } else {
        ""
    };
    page(
        "Check your email",
        "",
        &format!(
            r#"<p>{} <strong>{}</strong>. {expires}</p>
{note}{}
<form method="post" action="/authorize/code">
<input class="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" maxlength="12" required autofocus placeholder="000000" aria-label="Code">
<button>Sign in</button>
</form>
{resend}"#,
            if sent.linking {
                "To use Google sign-in, enter the 6-digit code we sent to"
            } else {
                "We sent a 6-digit code to"
            },
            escape(sent.email),
            alert(sent.error)
        ),
    )
}

pub fn add_passkey() -> Response {
    page(
        "Add a passkey",
        "",
        r#"<p>Next time, sign in with your fingerprint, face or device PIN instead of a code.</p>
<p class="error" id="passkey-error" role="alert" hidden></p>
<form><button type="button" data-passkey="register" autofocus>Add a passkey</button></form>
<form method="post" action="/authorize/continue"><button class="quiet">Not now</button></form>"#,
    )
}

/// Shown for a moment before the tab goes back to the app with its code.
pub fn done(email: &str, url: &str) -> Response {
    let url = escape(url);
    page(
        "You're signed in",
        &format!("<meta http-equiv=\"refresh\" content=\"1; url={url}\">\n"),
        &format!(
            r#"<p>Signed in as <strong>{}</strong>. Taking you back to woven.</p>
<div class="actions"><a class="button" href="{url}">Return to woven</a></div>"#,
            escape(email)
        ),
    )
}

pub fn failure(message: &str) -> Response {
    page(
        "Can't sign in",
        "",
        &format!(
            r#"<p role="alert">{}</p>
<p>Start again from woven.</p>"#,
            escape(message)
        ),
    )
}

pub fn signed_in() -> Response {
    page("You're signed in", "", "<p>You can close this tab.</p>")
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

pub async fn script() -> Response {
    asset("text/javascript; charset=utf-8", include_str!("sign-in.js"))
}

pub async fn style() -> Response {
    asset("text/css; charset=utf-8", include_str!("sign-in.css"))
}
