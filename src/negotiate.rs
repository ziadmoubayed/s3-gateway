use std::sync::{Arc, Mutex};

use crate::{config::Config, session::Sessions};
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::{HeaderMap, Response, StatusCode, header, header::HeaderValue};
use libgssapi::{
    context::{SecurityContext, ServerCtx},
    credential::{Cred, CredUsage},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_MECH_SPNEGO, GSS_NT_KRB5_PRINCIPAL, OidSet},
};
use s3s::Body;

// HTTP/1.1 Negotiate continuation state belongs to this TLS connection only.
#[derive(Clone, Default)]
pub struct Handshake(Arc<Mutex<Option<ServerCtx>>>);

pub fn acceptor(principal: &str) -> Result<Cred, crate::Error> {
    let name = Name::new(principal.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))?;
    let mut mechanisms = OidSet::new();
    mechanisms.add(GSS_MECH_KRB5)?;
    mechanisms.add(GSS_MECH_SPNEGO)?;
    Ok(Cred::acquire(
        Some(&name),
        None,
        CredUsage::Accept,
        Some(&mechanisms),
    )?)
}

fn reply(status: StatusCode, challenge: Option<HeaderValue>, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(value) = challenge {
        headers.insert(header::WWW_AUTHENTICATE, value);
    }
    if status == StatusCode::OK {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    response
}

fn start_challenge() -> Response<Body> {
    reply(
        StatusCode::UNAUTHORIZED,
        Some(HeaderValue::from_static("Negotiate")),
        Body::empty(),
    )
}

pub fn exchange(
    headers: HeaderMap,
    pending: Handshake,
    cred: Cred,
    config: &Config,
    sessions: &Sessions,
) -> Result<Response<Body>, crate::Error> {
    let mut state = pending.0.lock().map_err(|_| "handshake unavailable")?;
    let mut ctx = state.take().unwrap_or_else(|| ServerCtx::new(Some(cred)));
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Negotiate"))
        .and_then(|(_, data)| STANDARD.decode(data).ok());
    let Some(token) = token.filter(|t| !t.is_empty() && values.next().is_none()) else {
        return Ok(start_challenge());
    };
    let output = match ctx.step(&token, None) {
        Ok(out) => out,
        Err(_) => return Ok(start_challenge()),
    };
    let challenge = output
        .map(|buf| HeaderValue::try_from(format!("Negotiate {}", STANDARD.encode(&*buf))))
        .transpose()?;
    if !ctx.is_complete() {
        *state = Some(ctx);
        return Ok(reply(StatusCode::UNAUTHORIZED, challenge, Body::empty()));
    }
    if ctx.mechanism()? != GSS_MECH_KRB5 {
        return Ok(start_challenge());
    }
    let principal = ctx.source_name()?.display_name()?;
    let Some(user) = config.users.get(std::str::from_utf8(&principal)?) else {
        return Ok(reply(StatusCode::FORBIDDEN, challenge, Body::empty()));
    };
    let creds = sessions.issue(user, &config.bucket, ctx.lifetime()?.as_secs())?;
    Ok(reply(
        StatusCode::OK,
        challenge,
        Body::from(serde_json::to_vec(&creds)?),
    ))
}
