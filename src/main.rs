use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, OriginalUri, Query, State},
    http::StatusCode,
    response::Html,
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
    slots: Arc<Semaphore>,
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
    let permit = app
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "Scanner busy"))?;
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
) -> Result<Reply, Reply> {
    let start = Instant::now();
    let id = format!("req-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let ui = uri.path() == "/api/chat";
    let target = Target::resolve(&input).ok_or_else(|| {
        error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Invalid model or provider",
        )
    })?;
    if input.stream == Some(true) {
        return Err(error(StatusCode::BAD_REQUEST, "Streaming is unsupported"));
    }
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
    let (status, mut result) = if blocked {
        let violations:Vec<_>=report.hits.iter().map(|m|json!({"stage":m.stage_name,"type":m.entity_type,"snippet":m.text_snippet,"severity":m.severity})).collect();
        (
            StatusCode::FORBIDDEN,
            json!({"detail":{"error":"PromptGuard Security Policy Violation","request_id":id,"action":"BLOCK","blocked_by_stage":report.blocked_by,"reasons":report.reasons,"violations":violations}}),
        )
    } else {
        target.send(&app.client, &report.messages, app.mock).await
    };
    let ms = (start.elapsed().as_secs_f64() * 100000.).round() / 100.;
    if app
        .audit
        .record(
            &id,
            &addr.ip().to_string(),
            &user,
            &report,
            status.as_u16(),
            ms,
        )
        .is_err()
    {
        eprintln!("Audit write failed for {id}");
    }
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
        ));
    }
    if !blocked {
        result["promptguard_meta"] = json!({"request_id":id,"action":report.action,"redacted":report.action=="REDACT","detections_found":report.hits.len(),"provider":target.name,"latency_ms":ms});
    }
    Ok((status, Json(result)))
}
async fn demo(State(app): State<App>, Json(chat): Json<Chat>) -> Result<Json<Value>, Reply> {
    let target =
        Target::resolve(&chat).ok_or_else(|| error(StatusCode::BAD_REQUEST, "Invalid provider"))?;
    let text = chat
        .messages
        .iter()
        .filter(|m| m.role == "user")
        .filter_map(|m| m.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let mock = app.mock || !flag("ENABLE_LIVE_UNPROTECTED_DEMO", false);
    let (status, response) = target
        .send(&app.client, &[json!({"role":"user","content":text})], mock)
        .await;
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
    app.audit
        .logs(q)
        .map(Json)
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Audit log unavailable"))
}
async fn analytics(State(app): State<App>) -> Result<Json<Value>, Reply> {
    app.audit
        .analytics()
        .map(Json)
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Analytics unavailable"))
}
async fn home(State(app): State<App>) -> Json<Value> {
    Json(
        json!({"status":"Online","service":"PromptGuard AI Firewall Gateway","version":env!("CARGO_PKG_VERSION"),"mock_llm_mode":app.mock,
        "endpoints":{"chat_completions":"/v1/chat/completions","inspect_prompt":"/api/inspect","audit_logs":"/api/audit-logs","analytics":"/api/analytics","dashboard":"/dashboard"}}),
    )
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
    let port = env::var("PORT")
        .unwrap_or_else(|_| "8000".into())
        .parse::<u16>()?;
    let path = env::var("AUDIT_DB_PATH").unwrap_or_else(|_| {
        format!(
            "{}/audit.db",
            env::var("LOGS_DIR").unwrap_or_else(|_| "logs".into())
        )
    });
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
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let state = Arc::new(Gateway {
        scanner,
        audit: Audit::open(&path)?,
        client,
        mock: flag("MOCK_LLM_MODE", true),
        slots: Arc::new(Semaphore::new(4)),
    });
    let app = Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({"status":"healthy"})) }),
        )
        .route("/api/inspect", post(inspect))
        .layer(CorsLayer::permissive())
        .route("/", get(home))
        .route("/api/chat", post(chat))
        .route("/v1/chat/completions", post(chat))
        .route("/api/demo/unprotected", post(demo))
        .route("/api/audit-logs", get(logs))
        .route("/api/analytics", get(analytics))
        .route(
            "/chat",
            get(|| async { Html(include_str!("../app/static/index.html")) }),
        )
        .route(
            "/demo",
            get(|| async { Html(include_str!("../app/static/demo.html")) }),
        )
        .route(
            "/dashboard",
            get(|| async { Html(include_str!("../app/static/dashboard.html")) }),
        )
        .nest_service("/static", ServeDir::new("app/static"))
        .layer(DefaultBodyLimit::max(96 << 20))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind((host.as_str(), port)).await?;
    println!(
        "PromptGuard listening at http://{}/chat",
        listener.local_addr()?
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
