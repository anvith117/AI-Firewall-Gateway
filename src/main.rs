mod production;
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, OriginalUri, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use promptguard::{
    audit::{Audit, Filter},
    detect::Scanner,
    pipeline::{Chat, Inspection, Report},
    provider::Target,
};
use serde_json::{Value, json};
use std::{
    env,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::Semaphore, task::spawn_blocking};
use tower_http::{cors::CorsLayer, services::ServeDir};
use uuid::Uuid;

struct Gateway {
    scanner: Scanner,
    audit: Audit,
    client: reqwest::Client,
    mock: bool,
    hardened: bool,
    audit_failed: std::sync::atomic::AtomicBool,
    slots: Arc<Semaphore>,
    wait: Duration,
}
type App = Arc<Gateway>;
type Reply = (StatusCode, Json<Value>);
fn error(code: StatusCode, message: &str) -> Reply {
    (code, Json(json!({"error":message})))
}
fn flag(key: &str, default: bool) -> bool {
    match env::var(key).unwrap_or_default().to_lowercase().as_str() {
        "false" | "0" | "no" | "off" => false,
        "true" | "1" | "yes" | "on" => true,
        _ => default,
    }
}
async fn scan(
    app: &App,
    f: impl FnOnce(Scanner) -> Report + Send + 'static,
) -> Result<Report, Reply> {
    // Tokio serves waiters in FIFO order. Keep the permit with the blocking
    // job even if the HTTP caller disconnects during an inspection.
    let permit = tokio::time::timeout(app.wait, app.slots.clone().acquire_owned())
        .await
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "Scan queue timeout"))?
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "Scanner stopped"))?;
    let scanner = app.scanner.clone();
    spawn_blocking(move || {
        let _permit = permit;
        f(scanner)
    })
    .await
    .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Inspection failed"))
}
async fn inspect(
    State(app): State<App>,
    Json(input): Json<Inspection>,
) -> Result<Json<Value>, Reply> {
    if input.attachments.as_ref().is_some_and(|a| a.len() > 16) || input.prompt.len() > 2 << 20 {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Inspection limit exceeded",
        ));
    }
    Ok(Json(
        scan(&app, move |s| s.inspect(input)).await?.analysis(true),
    ))
}
async fn chat(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    Json(input): Json<Chat>,
) -> Result<Response, Reply> {
    if app.audit_failed.load(std::sync::atomic::Ordering::Acquire) {
        return Err(error(StatusCode::SERVICE_UNAVAILABLE, "Audit unavailable"));
    }
    let start = Instant::now();
    let id = format!("req-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let ui = uri.path() == "/api/chat";
    if app.hardened
        && (input
            .provider
            .as_deref()
            .is_some_and(|p| Some(p) != env::var("LLM_PROVIDER").ok().as_deref())
            || input
                .model
                .as_deref()
                .is_some_and(|m| m.contains(['/', ':']) || m.contains(".."))
            || input.max_tokens.is_some_and(|n| !(1..=8192).contains(&n))
            || input
                .messages
                .iter()
                .any(|m| !matches!(m.role.as_str(), "user" | "assistant")))
    {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Provider, model, role or output limit outside policy",
        ));
    }
    let target = Target::resolve(&input).ok_or_else(|| {
        error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Invalid model or provider",
        )
    })?;
    let stream = input.stream == Some(true) && !ui;
    if input.messages.is_empty()
        || input.messages.len() > 128
        || input.messages.iter().any(|m| {
            !matches!(
                m.role.as_str(),
                "user" | "assistant" | "system" | "developer"
            )
        })
    {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Invalid messages or role",
        ));
    }
    let parts = input
        .messages
        .iter()
        .map(|m| {
            m.attachments.as_ref().map_or(0, Vec::len) + m.content.as_array().map_or(0, Vec::len)
        })
        .sum::<usize>();
    let text_len = input
        .messages
        .iter()
        .map(|m| {
            m.content.as_str().map_or(0, str::len)
                + m.content
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| p["text"].as_str().map_or(0, str::len))
                    .sum::<usize>()
        })
        .sum::<usize>();
    if parts > 64 || text_len > 2 << 20 {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Message limit exceeded",
        ));
    }
    let user = input.user.unwrap_or_else(|| "employee-default".into());
    let report = scan(&app, move |s| s.process(input.messages)).await?;
    let blocked = report.action == "BLOCK";
    let (status, mut result, upstream) = if blocked {
        let violations:Vec<_>=report.hits.iter().map(|m|json!({"stage":m.stage_name,"type":m.entity_type,"snippet":if app.hardened { "[not recorded]" } else { m.text_snippet.as_str() },"severity":m.severity})).collect();
        (
            StatusCode::FORBIDDEN,
            json!({"detail":{"error":"PromptGuard Security Policy Violation","request_id":id,"action":"BLOCK","blocked_by_stage":report.blocked_by,"reasons":report.reasons,"violations":violations}}),
            None,
        )
    } else {
        target
            .request(&app.client, &report.messages, app.mock, stream)
            .await
    };
    let ms = (start.elapsed().as_secs_f64() * 100000.).round() / 100.;
    let audit_app = app.clone();
    let audit_id = id.clone();
    let report = spawn_blocking(move || {
        if audit_app
            .audit
            .record(
                &audit_id,
                &addr.ip().to_string(),
                &user,
                &report,
                status.as_u16(),
                ms,
            )
            .is_err()
        {
            eprintln!("Audit write failed for {audit_id}");
            if audit_app.hardened {
                audit_app
                    .audit_failed
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
        report
    })
    .await
    .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Audit unavailable"))?;
    if ui {
        let reply = if blocked {
            Value::Null
        } else if status.is_success() {
            result["choices"][0]["message"]["content"].clone()
        } else {
            result["error"].clone()
        };
        return Ok((
            if blocked { StatusCode::OK } else { status },
            Json(
                json!({"request_id":id,"message":{"role":"assistant","content":reply},"blocked":blocked,"security":report.analysis(false),"latency_ms":ms}),
            ),
        ).into_response());
    }
    if stream && status.is_success() {
        let body = if let Some(response) = upstream {
            // Forward SSE without buffering. No upstream is opened for a block.
            Body::from_stream(futures_util::stream::try_unfold(
                response,
                |mut response| async move {
                    response
                        .chunk()
                        .await
                        .map(|chunk| chunk.map(|b| (b, response)))
                },
            ))
        } else {
            // Native JSON providers and mock completions use a single SSE delta.
            let mut chunk = json!({"id":result["id"],"model":result["model"],"created":result["created"],
                "object":"chat.completion.chunk","choices":[{"index":0,"delta":result["choices"][0]["message"],"finish_reason":null}]});
            let first = chunk.to_string();
            chunk["choices"][0]["delta"] = json!({});
            chunk["choices"][0]["finish_reason"] = json!("stop");
            Body::from(format!(
                "data: {first}\n\ndata: {chunk}\n\ndata: [DONE]\n\n"
            ))
        };
        return Ok((
            status,
            [
                ("content-type", "text/event-stream"),
                ("cache-control", "no-cache"),
                ("x-promptguard-action", report.action),
                ("x-request-id", &id),
            ],
            body,
        )
            .into_response());
    }
    if !blocked {
        result["promptguard_meta"] = json!({"request_id":id,"action":report.action,"redacted":report.action=="REDACT","detections_found":report.hits.len(),"provider":target.name,"latency_ms":ms});
    }
    Ok((status, Json(result)).into_response())
}
async fn demo(State(app): State<App>, Json(chat): Json<Chat>) -> Result<Json<Value>, Reply> {
    let target =
        Target::resolve(&chat).ok_or_else(|| error(StatusCode::BAD_REQUEST, "Invalid provider"))?;
    let messages: Vec<_> = chat
        .messages
        .iter()
        .map(|m| {
            let content = m.content.as_str().map(str::to_owned).unwrap_or_else(|| {
                m.content
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|part| part["text"].as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            });
            json!({"role":m.role,"content":content})
        })
        .collect();
    let text = messages
        .iter()
        .filter(|m| m["role"] == "user")
        .filter_map(|m| m["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let mock = app.mock || !flag("ENABLE_LIVE_UNPROTECTED_DEMO", false);
    let (status, response) = target.send(&app.client, &messages, mock).await;
    Ok(Json(
        json!({"prompt_sent_to_llm":text,"llm_response":response["choices"][0]["message"]["content"],"status_code":status.as_u16(),"protected":false,"mock":mock,"warning":"Uninspected demonstration. Only use synthetic input."}),
    ))
}
async fn logs(State(app): State<App>, Query(q): Query<Filter>) -> Result<Json<Value>, Reply> {
    if q.limit.is_some_and(|n| !(1..=500).contains(&n)) {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Limit must be 1 to 500",
        ));
    }
    if q.search.as_ref().is_some_and(|s| s.len() > 256) {
        return Err(error(StatusCode::BAD_REQUEST, "Search is too long"));
    }
    spawn_blocking(move || app.audit.logs(q))
        .await
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Audit unavailable"))?
        .map(Json)
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Audit log unavailable"))
}
async fn analytics(State(app): State<App>) -> Result<Json<Value>, Reply> {
    spawn_blocking(move || app.audit.analytics())
        .await
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Analytics unavailable"))?
        .map(Json)
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Analytics unavailable"))
}
async fn home(State(app): State<App>) -> Json<Value> {
    Json(
        json!({"status":"Online","service":env::var("APP_NAME").unwrap_or_else(|_|"PromptGuard AI Firewall Gateway".into()),"version":env::var("VERSION").unwrap_or_else(|_|env!("CARGO_PKG_VERSION").into()),"mock_llm_mode":app.mock,
        "endpoints":{"chat_completions":"/v1/chat/completions","inspect_prompt":"/api/inspect","audit_logs":"/api/audit-logs","analytics":"/api/analytics","dashboard":"/dashboard","docs":"/docs","redoc":"/redoc","chat":"/api/chat"}}),
    )
}
async fn ready(State(app): State<App>) -> StatusCode {
    if !app.audit_failed.load(std::sync::atomic::Ordering::Acquire)
        && spawn_blocking(move || app.audit.ready())
            .await
            .unwrap_or(false)
    {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}
async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM listener");
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=term.recv()=>{}}
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    #[cfg(feature = "onnx")]
    promptguard::onnx::load()?;
    #[cfg(not(feature = "onnx"))]
    if env::var_os("INTENT_ONNX_DIR").is_some() || env::var_os("GLINER_ONNX_DIR").is_some() {
        return Err("Build with --features onnx to load optional models".into());
    }
    let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let hardened = production::enabled(&host)?;
    let forward = hardened && production::forward()?;
    if hardened
        && (flag("AUDIT_STORE_ORIGINALS", false) || flag("ENABLE_LIVE_UNPROTECTED_DEMO", false))
    {
        return Err("Original logging and unprotected demos are forbidden in production".into());
    }
    let port = env::var("PORT")
        .unwrap_or_else(|_| "8000".into())
        .parse::<u16>()?;
    let path = env::var("AUDIT_DB_PATH").unwrap_or_else(|_| {
        format!(
            "{}/audit.db",
            env::var("LOGS_DIR").unwrap_or_else(|_| "logs".into())
        )
    });
    if hardened && (path.is_empty() || path == ":memory:") {
        return Err("Use a persistent production audit database".into());
    }
    if let Some(dir) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(dir)?;
    }
    let threshold = env::var("INTENT_MODEL_CONFIDENCE_THRESHOLD")
        .unwrap_or_else(|_| "0.65".into())
        .parse::<f32>()?;
    if !(0.0..=1.0).contains(&threshold) {
        return Err("Invalid intent threshold".into());
    }
    let scanner = Scanner {
        stages: [
            "ENABLE_STAGE_1_PII",
            "ENABLE_STAGE_2_CREDENTIALS",
            "ENABLE_STAGE_3_FINANCIAL",
            "ENABLE_STAGE_4_INTENT",
        ]
        .map(|n| flag(n, true)),
        threshold,
        media: flag("ENABLE_MEDIA_SCANNING", true),
        max_bytes: env::var("MAX_ATTACHMENT_SIZE_MB")
            .unwrap_or_else(|_| "10".into())
            .parse::<usize>()?
            .min(64)
            << 20,
    };
    if hardened
        && (!scanner.media
            || !scanner.stages.iter().all(|s| *s)
            || threshold > 0.65
            || scanner.max_bytes == 0)
    {
        return Err("Production requires all scanners, positive attachment size and intent threshold <= 0.65".into());
    }
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let jobs = env::var("SCAN_CONCURRENCY")
        .unwrap_or_else(|_| "4".into())
        .parse::<usize>()?;
    let seconds = env::var("SCAN_QUEUE_TIMEOUT_SECS")
        .unwrap_or_else(|_| "30".into())
        .parse::<u64>()?;
    if !(1..=128).contains(&jobs) || !(1..=600).contains(&seconds) {
        return Err("SCAN_CONCURRENCY must be 1..128 and SCAN_QUEUE_TIMEOUT_SECS 1..600".into());
    }
    let audit = Audit::open(&path)?.configure(
        flag("AUDIT_STORE_ORIGINALS", false),
        env::var("AUDIT_LOG_FILE").ok(),
    )?;
    let state = Arc::new(Gateway {
        scanner,
        hardened,
        audit_failed: false.into(),
        audit: if hardened {
            audit.metadata_only()
        } else {
            audit
        },
        client,
        mock: !hardened && flag("MOCK_LLM_MODE", true),
        slots: Arc::new(Semaphore::new(jobs)),
        wait: Duration::from_secs(seconds),
    });
    let common = Router::new().route("/api/inspect", post(inspect));
    let common = if hardened {
        common
    } else {
        common.layer(CorsLayer::permissive())
    };
    let common = common
        .route("/api/audit-logs", get(logs))
        .route("/api/analytics", get(analytics))
        .route(
            "/dashboard",
            get(|| async { Html(include_str!("../app/static/dashboard.html")) }),
        );
    let common = if forward || !hardened {
        common
            .route("/api/chat", post(chat))
            .route("/v1/chat/completions", post(chat))
    } else {
        common
    };
    let app = if hardened {
        production::routes(common)?
    } else {
        common
            .route("/", get(home))
            .route(
                "/openapi.json",
                get(|| async {
                    (
                        [("content-type", "application/json")],
                        include_str!("../app/static/openapi.json"),
                    )
                }),
            )
            .route(
                "/docs",
                get(|| async { Html(include_str!("../app/static/docs.html")) }),
            )
            .route(
                "/redoc",
                get(|| async { Html(include_str!("../app/static/redoc.html")) }),
            )
            .route("/api/demo/unprotected", post(demo))
            .route(
                "/chat",
                get(|| async { Html(include_str!("../app/static/index.html")) }),
            )
            .route(
                "/demo",
                get(|| async { Html(include_str!("../app/static/demo.html")) }),
            )
            .nest_service("/static", ServeDir::new("app/static"))
            .layer(DefaultBodyLimit::max(96 << 20))
    };
    let health = Router::new().route(
        "/health",
        get(|| async { Json(json!({"status":"healthy"})) }),
    );
    let health = if hardened {
        health
    } else {
        health.layer(CorsLayer::permissive())
    };
    let app = app
        .merge(health)
        .route("/ready", get(ready))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind((host.as_str(), port)).await?;
    if !hardened && !listener.local_addr()?.ip().is_loopback() {
        return Err("Local mode must use loopback".into());
    }
    println!("PromptGuard listening at http://{}", listener.local_addr()?);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}
