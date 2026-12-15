// The report's sessions view. Normative source: [Spec §9 — Operator CLI](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#9-operator-cli):
// one line per session, per peer and per server — the tools discovered,
// the capability fingerprints, the invocation counts, transport and mode.

use agentpcap_ledger::{now_rfc3339, LedgerReader};
use serde_json::{json, Map, Value};
use std::io::Write;

/// One session line: the operator's who-called-what answer. The
/// aggregation reads the ledger's session event records: the session's
/// capability face from `init`, the tools from `tools-list`, the
/// invocation count from `tools-call`.
pub fn sessions(ledger_path: &std::path::Path, actor: &str) -> Result<Vec<Value>, String> {
    let reader = LedgerReader::open(ledger_path, actor).map_err(|e| e.to_string())?;
    let mut views: Map<String, Value> = Map::new();
    for rec in reader.records() {
        // the aggregation key rides (host, session_id): pipe session
        // ids carry only process ids, and two collector nodes hold the
        // same pid space — a merged operator ledger never folds two
        // hosts' conversations into one row
        let host_face = rec["host"].as_str().unwrap_or("").to_string();
        let session_face = rec["session_id"]
            .as_str()
            .unwrap_or_else(|| rec["peer"].as_str().unwrap_or("unknown"))
            .to_string();
        let session_key = format!("{host_face}|{session_face}");
        let view = views
            .entry(session_key.clone())
            .or_insert_with(|| {
                json!({
                    "host": rec["host"],
                    "peer": rec["peer"],
                    "session_id": session_face,
                    "transport": rec["transport"],
                    "mode": rec["mode"],
                    "server": null,
                    "cap_fingerprint": null,
                    "protocol_version": null,
                    "tools": [],
                    "invocations": 0,
                    "unidentified": 0,
                    "first_ts": rec["ts"],
                    "last_ts": rec["ts"],
                })
            });
        let obj = view.as_object_mut().expect("the view stays an object");
        let ts = rec["ts"].as_str().unwrap_or_default();
        if ts > obj["last_ts"].as_str().unwrap_or_default() {
            obj["last_ts"] = json!(ts);
        }
        if ts < obj["first_ts"].as_str().unwrap_or_default() {
            obj["first_ts"] = json!(ts);
        }
        // the identity face is a per-record face, not a report-time
        // lookup: the merged record's pid is the CLIENT writer's pid, so
        // a report-time /proc stamp names the wrong process, and a
        // remote ledger's pid collides with an unrelated local process.
        // When a row already carries the wire face (the tap stamps the
        // pipe's far-end server identity), the view mirrors it verbatim.
        if rec["peer_identity"].is_string() {
            obj.insert("peer_identity".to_string(), json!(rec["peer_identity"]));
        }
        // the capability face: the session's established face wins over
        // per-record absence
        if rec["cap_fingerprint"].is_string() {
            obj["cap_fingerprint"] = json!(rec["cap_fingerprint"]);
        }
        if rec["protocol_version"].is_string() {
            obj["protocol_version"] = json!(rec["protocol_version"]);
        }
        // the server name rides the initialize result's serverInfo
        if let Some(server) = rec["payload"]["result"]["serverInfo"]["name"]
            .as_str()
        {
            obj["server"] = json!(server);
        }
        // the tools face: the LATEST tools-list names the server's
        // current set — descriptions refresh on a later fetch of the
        // same list and removed tools leave the view
        if let Some(tools) = rec["payload"]["result"]["tools"].as_array() {
            let refreshed: Vec<Value> = tools
                .iter()
                .filter_map(|t| {
                    t["name"].as_str().map(|name| {
                        json!({"name": name, "description": t["description"].as_str().unwrap_or("")})
                    })
                })
                .collect();
            obj["tools"] = json!(refreshed);
        }
        if rec["event"] == "tools-call" {
            let calls = obj["invocations"].as_u64().unwrap_or(0);
            obj["invocations"] = json!(calls + 1);
        }
        if rec["verdict"] == "agent-unidentified" {
            let n = obj["unidentified"].as_u64().unwrap_or(0);
            obj["unidentified"] = json!(n + 1);
        }
    }
    Ok(views.into_values().collect())
}

/// Print the sessions view as JSON Lines to stdout.
pub fn print_sessions(view: Vec<Value>) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for v in &view {
        serde_json::to_writer(&mut out, v)?;
        writeln!(out)?;
    }
    out.flush()
}

/// A fresh event stamp for the drift lines.
pub fn stamp() -> String {
    now_rfc3339()
}
