//! Explicitly separate the local demo from the authenticated service.
use crate::{App, error};
use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use std::{
    env,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

pub fn enabled(host: &str) -> Result<bool, &'static str> {
    match env::var("PROMPTGUARD_PRODUCTION").as_deref() {
        Ok("true" | "1") => Ok(true),
        Ok("false" | "0") | Err(env::VarError::NotPresent) => {
            if !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) && host != "localhost" {
                return Err("Non-loopback listeners require PROMPTGUARD_PRODUCTION=true");
            }
            Ok(false)
        }
        _ => Err("Invalid PROMPTGUARD_PRODUCTION value"),
    }
}

pub fn forward() -> Result<bool, &'static str> {
    match env::var("PROMPTGUARD_MODE").as_deref() {
        Ok("forward") => {
            if env::var("MOCK_LLM_MODE").as_deref() != Ok("false") {
                return Err("Forward mode requires explicit MOCK_LLM_MODE=false");
            }
            promptguard::provider::Target::validate_config()?;
            Ok(true)
        }
        Ok("inspect") | Err(env::VarError::NotPresent) => Ok(false),
        _ => Err("PROMPTGUARD_MODE must be inspect or forward"),
    }
}

fn token(key: &str) -> Result<Vec<u8>, &'static str> {
    let value = env::var(key).unwrap_or_default();
    if !(32..=256).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "Set distinct PROMPTGUARD_API_TOKEN and PROMPTGUARD_ADMIN_TOKEN (32-256 printable non-space ASCII bytes)",
        );
    }
    Ok(format!("Bearer {value}").into_bytes())
}
struct Budget {
    window: Mutex<(Instant, u32)>,
    limit: u32,
    requests: Arc<Semaphore>,
}
impl Budget {
    fn new(limit: u32, parallel: usize) -> Self {
        Self {
            window: Mutex::new((Instant::now(), 0)),
            limit,
            requests: Arc::new(Semaphore::new(parallel)),
        }
    }
    fn admit(&self) -> bool {
        let mut window = self.window.lock().unwrap();
        if window.0.elapsed() >= Duration::from_secs(60) {
            *window = (Instant::now(), 0);
        }
        if window.1 >= self.limit {
            return false;
        }
        window.1 += 1;
        true
    }
}
struct Access {
    api: Vec<u8>,
    admin: Vec<u8>,
    calls: Budget,
    management: Budget,
}

async fn authorize(State(access): State<Arc<Access>>, req: Request, next: Next) -> Response {
    let mut headers = req.headers().get_all(header::AUTHORIZATION).iter();
    let supplied = headers.next().map_or(&[][..], |h| h.as_bytes());
    let api = bool::from(supplied.ct_eq(&access.api));
    let admin = bool::from(supplied.ct_eq(&access.admin));
    if headers.next().is_some() || !(api || admin) {
        return (
            [(header::WWW_AUTHENTICATE, "Bearer")],
            error(StatusCode::UNAUTHORIZED, "Authentication required"),
        )
            .into_response();
    }
    let allowed = match req.uri().path() {
        "/api/inspect" => true,
        "/v1/chat/completions" | "/api/chat" => api,
        "/api/audit-logs" | "/api/analytics" | "/dashboard" => admin,
        _ => false,
    };
    if !allowed {
        return error(StatusCode::FORBIDDEN, "Insufficient permissions").into_response();
    }
    let budget = if admin {
        &access.management
    } else {
        &access.calls
    };
    if !budget.admit() {
        return (
            [(header::RETRY_AFTER, "60")],
            error(StatusCode::TOO_MANY_REQUESTS, "Request budget exhausted"),
        )
            .into_response();
    }
    // Bound memory before reading JSON, including slow clients. This limit
    // is independent of the FIFO scan queue and lasts through SSE delivery.
    let Ok(permit) = budget.requests.clone().try_acquire_owned() else {
        return (
            [(header::RETRY_AFTER, "1")],
            error(StatusCode::TOO_MANY_REQUESTS, "Service busy"),
        )
            .into_response();
    };
    let Ok(response) = tokio::time::timeout(Duration::from_secs(100), next.run(req)).await else {
        return error(StatusCode::GATEWAY_TIMEOUT, "Request timed out").into_response();
    };
    let (mut parts, body) = response.into_parts();
    parts
        .headers
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    parts
        .headers
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    parts
        .headers
        .insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    let stream = futures_util::stream::unfold(
        (body.into_data_stream(), permit),
        |(mut body, permit)| async move {
            use futures_util::StreamExt;
            body.next().await.map(|item| (item, (body, permit)))
        },
    );
    Response::from_parts(parts, Body::from_stream(stream))
}

pub fn routes(router: Router<App>) -> Result<Router<App>, &'static str> {
    let api = token("PROMPTGUARD_API_TOKEN")?;
    let admin = token("PROMPTGUARD_ADMIN_TOKEN")?;
    if api == admin {
        return Err("Service and administrative tokens must differ");
    }
    let rate = env::var("PROMPTGUARD_REQUESTS_PER_MINUTE")
        .unwrap_or_else(|_| "600".into())
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=1_000_000).contains(n))
        .ok_or("Invalid PROMPTGUARD_REQUESTS_PER_MINUTE")?;
    let access = Arc::new(Access {
        api,
        admin,
        calls: Budget::new(rate, 32),
        management: Budget::new(120, 4),
    });
    Ok(router
        .layer(DefaultBodyLimit::max(16 << 20))
        .route_layer(middleware::from_fn_with_state(access, authorize)))
}
