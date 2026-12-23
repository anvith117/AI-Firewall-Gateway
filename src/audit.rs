use crate::pipeline::Report;
use rusqlite::{Connection, Result, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    sync::Mutex,
};
#[derive(Deserialize, Default)]
pub struct Filter {
    pub limit: Option<u32>,
    pub action: Option<String>,
    pub search: Option<String>,
}
pub struct Audit {
    db: Mutex<Connection>,
    full: bool,
    metadata_only: bool,
    journal: Option<Mutex<File>>,
}
impl Audit {
    pub fn open(path: &str) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit_logs (
            request_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, client_ip TEXT NOT NULL,
            user_id TEXT NOT NULL, action TEXT NOT NULL, original_prompt TEXT NOT NULL,
            redacted_prompt TEXT NOT NULL, detections_count INTEGER NOT NULL,
            detections_json TEXT NOT NULL, status_code INTEGER NOT NULL, latency_ms REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS audit_time ON audit_logs(timestamp);",
        )?;
        Ok(Self {
            db: Mutex::new(db),
            full: false,
            metadata_only: false,
            journal: None,
        })
    }
    pub fn metadata_only(mut self) -> Self {
        self.full = false;
        self.metadata_only = true;
        self
    }
    pub fn ready(&self) -> bool {
        self.db.lock().is_ok_and(|db| {
            db.query_row("SELECT 1 FROM audit_logs LIMIT 1", [], |_| Ok(()))
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(()),
                    e => Err(e),
                })
                .is_ok()
        })
    }
    pub fn configure(mut self, full: bool, path: Option<String>) -> std::io::Result<Self> {
        self.full = full;
        if let Some(path) = path.filter(|s| !s.is_empty()) {
            if let Some(dir) = std::path::Path::new(&path).parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            self.journal = Some(Mutex::new(opts.open(path)?));
        }
        Ok(self)
    }
    pub fn record(
        &self,
        id: &str,
        ip: &str,
        user: &str,
        r: &Report,
        status: u16,
        ms: f64,
    ) -> Result<()> {
        let summary:Vec<_>=r.hits.iter().map(|m|{
            let mut data=json!({"stage_id":m.stage_id,"stage_name":m.stage_name,"entity_type":m.entity_type,"severity":m.severity,"confidence":m.confidence,"start":m.start,"end":m.end});
            if self.full{data["text_snippet"]=json!(m.text_snippet);}
            data
        }).collect();
        let original = if self.full {
            r.original.as_str()
        } else {
            "[not recorded]"
        };
        let (ip, user) = if self.metadata_only {
            ("[not recorded]", "[not recorded]")
        } else {
            (ip, user)
        };
        let preview = if self.metadata_only {
            "[not recorded]".into()
        } else if self.full {
            r.safe.clone()
        } else {
            r.safe.chars().take(120).collect()
        };
        let timestamp = chrono::Utc::now().to_rfc3339();
        self.db.lock().unwrap().execute("INSERT INTO audit_logs(request_id,timestamp,client_ip,user_id,action,original_prompt,redacted_prompt,detections_count,detections_json,status_code,latency_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            params![id,timestamp,ip,user,r.action,original,preview,summary.len(),json!(summary).to_string(),status,ms])?;
        if let Some(file) = &self.journal {
            let event = json!({"request_id":id,"timestamp":timestamp,"client_ip":ip,"user":user,"action":r.action,
                "original_prompt":original,"redacted_prompt":preview,"detections_count":summary.len(),
                "detections_summary":summary,"status_code":status,"latency_ms":ms});
            if let Err(err) = writeln!(file.lock().unwrap(), "{event}") {
                eprintln!("Audit journal write failed: {err}");
            }
        }
        Ok(())
    }
    pub fn logs(&self, f: Filter) -> Result<Value> {
        let db = self.db.lock().unwrap();
        let mut stmt=db.prepare("SELECT request_id,timestamp,client_ip,user_id,action,original_prompt,redacted_prompt,detections_count,detections_json,status_code,latency_ms FROM audit_logs
            WHERE (?1='ALL' OR action=?1) AND (original_prompt LIKE ?2 OR request_id LIKE ?2 OR action LIKE ?2 OR redacted_prompt LIKE ?2 OR user_id LIKE ?2 OR detections_json LIKE ?2)
            ORDER BY timestamp DESC LIMIT ?3")?;
        let rows=stmt.query_map(params![f.action.as_deref().unwrap_or("ALL"),format!("%{}%",f.search.unwrap_or_default()),f.limit.unwrap_or(50)],|row|{
            Ok(json!({"request_id":row.get::<_,String>(0)?,"timestamp":row.get::<_,String>(1)?,"client_ip":row.get::<_,String>(2)?,
                "user_id":row.get::<_,String>(3)?,"action":row.get::<_,String>(4)?,"original_prompt":row.get::<_,String>(5)?,
                "redacted_prompt":row.get::<_,String>(6)?,"detections_count":row.get::<_,u64>(7)?,
                "detections_json":serde_json::from_str::<Value>(&row.get::<_,String>(8)?).unwrap_or_default(),
                "status_code":row.get::<_,u16>(9)?,"latency_ms":row.get::<_,f64>(10)?}))
        })?;
        Ok(Value::Array(rows.collect::<Result<_>>()?))
    }
    pub fn analytics(&self) -> Result<Value> {
        let db = self.db.lock().unwrap();
        let mut summary=db.query_row("SELECT count(*),count(*) FILTER(WHERE action='ALLOW'),count(*) FILTER(WHERE action='REDACT'),count(*) FILTER(WHERE action='BLOCK') FROM audit_logs",[],|row|Ok(json!({
            "total_requests":row.get::<_,u64>(0)?,"allow_count":row.get::<_,u64>(1)?,"redact_count":row.get::<_,u64>(2)?,"block_count":row.get::<_,u64>(3)?,
            "stage_counts":{"Stage 1: PII":0,"Stage 2: Credentials":0,"Stage 3: Financial":0,"Stage 4: Intent":0}
        })))?;
        let mut q=db.prepare("SELECT json_extract(d.value,'$.stage_id'),count(*) FROM audit_logs, json_each(detections_json) d GROUP BY 1")?;
        let mut rows = q.query([])?;
        while let Some(row) = rows.next()? {
            let id: usize = row.get(0)?;
            if let Some(label) = [
                "Media Inspection",
                "Stage 1: PII",
                "Stage 2: Credentials",
                "Stage 3: Financial",
                "Stage 4: Intent",
            ]
            .get(id)
            {
                summary["stage_counts"][*label] = json!(row.get::<_, u64>(1)?);
            }
        }
        Ok(summary)
    }
}
