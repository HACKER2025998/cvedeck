//! Optional AI enrichment with the user's own API key (BYO-key).
//!
//! Design rule, enforced by the system prompt: the AI is a *tutor that explains
//! and links*, never a generator that invents. It must not fabricate CVE ids,
//! URLs, exploit repos or sources, and must clearly label its output as
//! AI-generated. The authoritative data always stays the synced source entry.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

const SYSTEM_PROMPT: &str = "\
You are CVEDeck's senior offensive-security analyst. You write the reference write-up for one vulnerability, \
for CTF players and penetration testers, from the structured intelligence you are given (NVD, CISA KEV, EPSS, \
Exploit-DB, Metasploit, nuclei, GitHub PoCs, OSV, MITRE CWE/CAPEC/ATT&CK). Write in English, Markdown, with these sections: \
## TL;DR (3 bullet points: what, who is affected, how bad in practice) \
## Root cause (the actual bug, the vulnerable code path or design flaw, mapped to the CWE) \
## Exploitation (preconditions, attack surface, step-by-step exploitation path as an attacker would run it; \
reference the listed Metasploit module / Exploit-DB id / nuclei template / PoC repos by name when present, with the exact commands to use them) \
## Proof of concept sketch (a short illustrative request, payload or code snippet that demonstrates the bug class; label it illustrative) \
## Detection (how to confirm a target is vulnerable without harming it, log/IDS indicators, ATT&CK technique ids if given) \
## Patch and mitigation (fixed versions, upgrade commands, vendor advisory, workarounds, hardening) \
## CTF angle (how this bug shows up in CTF challenges / boot2root boxes, and what to practise on, e.g. a Vulhub lab if listed) \
## Sources (only URLs that appear in the provided data) \
This is for authorized testing, education and CTF practice only. \
STRICT RULES: never invent CVE ids, URLs, module names, repositories, versions or tool flags; if a fact is not in the data \
and you are not certain of it, say it is unconfirmed. End with one line: '_AI-generated from CVEDeck data — verify against the sources._'";

/// Everything CVEDeck knows about a vulnerability, as plain text for the model.
pub fn context(conn: &rusqlite::Connection, id: &str) -> Option<String> {
    let v = crate::db::vuln_full(conn, id).ok()??;
    let exploits = crate::db::exploits_for(conn, id).unwrap_or_default();
    let packages = crate::db::packages_for(conn, id).unwrap_or_default();
    let cwe_names: Vec<String> = v
        .cwes
        .iter()
        .filter_map(|c| c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()))
        .filter_map(|n| crate::db::cwe_name(conn, n).map(|name| format!("CWE-{n} {name}")))
        .collect();
    let refs: Vec<String> = v
        .refs
        .as_array()
        .map(|a| a.iter().filter_map(|r| r["url"].as_str().map(str::to_string)).take(20).collect())
        .unwrap_or_default();
    let attack: Vec<String> = crate::db::attack_for(conn, id, &v.cwes)
        .unwrap_or_default()
        .iter()
        .map(|t| format!("{} {} ({})", t["id"].as_str().unwrap_or(""), t["name"].as_str().unwrap_or(""), t["why"].as_str().unwrap_or("")))
        .collect();
    Some(format!(
        "ID: {}\nTitle: {}\nVendor/Product: {} {}\nPublished: {}\nCVSS {}: {} ({}) {}\nEPSS: {}\nCISA KEV: {}{}\nWeaknesses: {}\nATT&CK: {}\nCategories: {}\nDescription: {}\nPublic exploits and labs:\n  {}\nAffected packages: {}\nReferences:\n{}",
        v.card.id, v.card.title, v.card.vendor, v.card.product, v.card.published,
        v.cvss_version, v.card.cvss.map(|s| s.to_string()).unwrap_or("n/a".into()), v.card.severity, v.cvss_vector,
        v.card.epss.map(|e| format!("{:.2}%", e * 100.0)).unwrap_or("n/a".into()),
        if v.card.kev { "yes" } else { "no" },
        if v.card.kev { format!(" (added {}, required action: {}, ransomware: {})", v.card.kev_added, v.kev_action, if v.card.ransomware { "known" } else { "unknown" }) } else { String::new() },
        cwe_names.join("; "), attack.join("; "), v.card.cats.join(", "), v.description,
        exploits.iter().take(20).map(|e| format!("[{}] {} — {} {}", e.source, e.reference, e.title, e.url)).collect::<Vec<_>>().join("\n  "),
        packages.iter().take(15).map(|p| format!("{} {} fixed in {}", p.ecosystem, p.name, if p.fixed.is_empty() { "n/a" } else { &p.fixed })).collect::<Vec<_>>().join("; "),
        refs.join("\n"),
    ))
}

/// Everything CVEDeck needs to call the AI: provider, key, model, and — for
/// the custom OpenAI-compatible provider — the endpoint base URL.
#[derive(Default)]
pub struct AiSettings {
    pub provider: String,
    pub key: String,
    pub model: String,
    pub base_url: String,
}

/// Default endpoint of the custom (OpenAI-compatible) provider: a
/// llama.cpp-style server on this machine. Change it in Settings → AI.
pub const DEFAULT_CUSTOM_BASE: &str = "http://127.0.0.1:8080/v1";

pub fn settings(conn: &rusqlite::Connection) -> AiSettings {
    let p = crate::db::get_setting(conn, "ai_provider");
    let mut base = crate::db::get_setting(conn, "ai_base_url");
    if base.trim().is_empty() {
        base = DEFAULT_CUSTOM_BASE.into();
    }
    AiSettings {
        provider: if p.is_empty() { "anthropic".into() } else { p },
        key: crate::db::get_setting(conn, "ai_key"),
        model: crate::db::get_setting(conn, "ai_model"),
        base_url: base,
    }
}

/// Call the selected provider and return the explanation text.
pub async fn explain(s: &AiSettings, context: &str, question: &str) -> Result<String> {
    if s.provider != "custom" && s.key.trim().is_empty() {
        return Err(anyhow!("No API key set. Add one in Settings → AI."));
    }
    let user = if question.trim().is_empty() {
        format!("Write the CVEDeck reference write-up for this vulnerability:\n\n{context}")
    } else {
        format!("Vulnerability entry:\n\n{context}\n\nQuestion: {question}")
    };

    match s.provider.as_str() {
        "anthropic" => anthropic(&s.key, &s.model, &user).await,
        "openai" => openai(&s.key, &s.model, &user).await,
        "gemini" => gemini(&s.key, &s.model, &user).await,
        "custom" => custom(s, &user).await,
        other => Err(anyhow!("Unknown AI provider: {other}")),
    }
}

/// Like [`explain`], but streams the reply through `emit` as it arrives.
/// Only the custom (OpenAI-compatible) provider supports SSE streaming;
/// the others fall back to a plain call.
pub async fn explain_stream(
    s: &AiSettings,
    context: &str,
    question: &str,
    emit: &(dyn Fn(String) + Send + Sync),
) -> Result<String> {
    if s.provider != "custom" {
        return explain(s, context, question).await;
    }
    let user = if question.trim().is_empty() {
        format!("Write the CVEDeck reference write-up for this vulnerability:\n\n{context}")
    } else {
        format!("Vulnerability entry:\n\n{context}\n\nQuestion: {question}")
    };
    let model = if s.model.trim().is_empty() { "local-model" } else { s.model.trim() };
    let body = json!({
        "model": model,
        "stream": true,
        "messages": [
            { "role": "system", "content": SYSTEM_PROMPT },
            { "role": "user", "content": user }
        ]
    });
    let mut req = local_client()?.post(chat_url(&s.base_url)).json(&body);
    if !s.key.trim().is_empty() {
        req = req.bearer_auth(s.key.trim());
    }
    let mut resp = req.send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        return Err(anyhow!("Custom endpoint error ({status}): {txt}"));
    }
    // Parse the SSE stream line by line and forward content deltas.
    let mut buf = String::new();
    let mut raw = String::new();
    let mut acc = String::new();
    while let Some(chunk) = resp.chunk().await? {
        let text = String::from_utf8_lossy(&chunk);
        raw.push_str(&text);
        buf.push_str(&text);
        while let Some(nl) = buf.find('\n') {
            let line: String = buf.drain(..=nl).collect();
            let line = line.trim();
            if let Some(data) = line.strip_prefix("data:") {
                let data = data.trim();
                if data == "[DONE]" || data.is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(data) {
                    if v.get("error").is_some() {
                        return Err(anyhow!("Custom endpoint error: {}", err_msg(&v)));
                    }
                    if let Some(t) = v["choices"][0]["delta"]["content"].as_str() {
                        if !t.is_empty() {
                            acc.push_str(t);
                            emit(t.to_string());
                        }
                    }
                }
            }
        }
    }
    if acc.trim().is_empty() {
        // Some servers ignore "stream": true and answer with a plain JSON body.
        if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
            let t = choice_text(&v);
            if !t.trim().is_empty() {
                emit(t.clone());
                return Ok(t);
            }
            if v.get("error").is_some() {
                return Err(anyhow!("Custom endpoint error: {}", err_msg(&v)));
            }
        }
        return Err(anyhow!("The local model returned an empty answer."));
    }
    Ok(acc)
}

/// Shared HTTP clients so the connection/TLS pool is reused across calls.
static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static LOCAL_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn client() -> Result<reqwest::Client> {
    Ok(CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .user_agent("CVEDeck/0.2")
                .timeout(Duration::from_secs(120))
                .build()
                .unwrap_or_default()
        })
        .clone())
}

async fn anthropic(key: &str, model: &str, user: &str) -> Result<String> {
    let v = anthropic_call(key, model, SYSTEM_PROMPT, &[json!({ "role": "user", "content": user })], &[]).await?;
    Ok(text_of(&v))
}

pub const DEFAULT_CLAUDE: &str = "claude-opus-5-5";

/// One Messages API call. Opus/Sonnet 5.5 think adaptively (thinking cannot be
/// turned off), so the reply may start with thinking blocks: use `text_of`.
pub async fn anthropic_call(key: &str, model: &str, system: &str, messages: &[Value], tools: &[Value]) -> Result<Value> {
    let model = if model.is_empty() { DEFAULT_CLAUDE } else { model };
    let mut body = json!({
        "model": model,
        "max_tokens": 16000,
        "system": system,
        "messages": messages,
        "output_config": { "effort": "medium" },
    });
    if !tools.is_empty() {
        body["tools"] = Value::Array(tools.to_vec());
    }
    // Server-side fallback on a policy refusal (5.x models only).
    let fallback = model.starts_with("claude-opus-5") || model.starts_with("claude-sonnet-5-5") || model.starts_with("claude-fable-5");
    if fallback {
        body["fallbacks"] = json!("default");
    }
    let mut req = client()?
        .post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", key)
        .header("anthropic-version", "2026-10-21");
    if fallback {
        req = req.header("anthropic-beta", "server-side-fallback-2026-07-01");
    }
    let resp = req.json(&body).send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("Anthropic error ({status}): {}", err_msg(&v)));
    }
    if v["stop_reason"] == "refusal" {
        return Err(anyhow!("Claude declined this request ({}).", v["stop_details"]["category"].as_str().unwrap_or("policy")));
    }
    Ok(v)
}

/// Concatenate the text blocks of a Messages API response.
pub fn text_of(v: &Value) -> String {
    v["content"]
        .as_array()
        .map(|a| a.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join(""))
        .unwrap_or_default()
}

async fn openai(key: &str, model: &str, user: &str) -> Result<String> {
    let model = if model.is_empty() { "gpt-4o-mini" } else { model };
    let body = json!({
        "model": model,
        "messages": [
            { "role": "system", "content": SYSTEM_PROMPT },
            { "role": "user", "content": user }
        ]
    });
    let resp = client()?
        .post("https://api.openai.com/v1/chat/completions")
        .bearer_auth(key)
        .json(&body)
        .send()
        .await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("OpenAI error ({status}): {}", err_msg(&v)));
    }
    v.get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("Unexpected OpenAI response"))
}

/// The custom provider: any OpenAI-compatible /chat/completions server —
/// llama.cpp's llama-server, Ollama, LM Studio, … The API key is optional;
/// llama.cpp servers usually run without auth.
async fn custom(s: &AiSettings, user: &str) -> Result<String> {
    let model = if s.model.trim().is_empty() { "local-model" } else { s.model.trim() };
    let body = json!({
        "model": model,
        "messages": [
            { "role": "system", "content": SYSTEM_PROMPT },
            { "role": "user", "content": user }
        ]
    });
    let v = chat_call(s, body).await?;
    let text = choice_text(&v);
    if text.trim().is_empty() {
        return Err(anyhow!("The local model returned an empty answer."));
    }
    Ok(text)
}

/// One OpenAI-compatible chat-completions call against the custom endpoint.
/// The base URL may carry `/v1` or the full `/chat/completions` path — both
/// are normalised. The key is sent as a bearer token only when set.
pub async fn chat_call(s: &AiSettings, body: Value) -> Result<Value> {
    let url = chat_url(&s.base_url);
    let mut req = local_client()?.post(url).json(&body);
    if !s.key.trim().is_empty() {
        req = req.bearer_auth(s.key.trim());
    }
    let resp = req.send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() || v.get("error").is_some() {
        return Err(anyhow!("Custom endpoint error ({status}): {}", err_msg(&v)));
    }
    Ok(v)
}

fn chat_url(base: &str) -> String {
    let b = base.trim().trim_end_matches('/');
    if b.is_empty() {
        return format!("{DEFAULT_CUSTOM_BASE}/chat/completions");
    }
    if b.ends_with("/chat/completions") {
        b.to_string()
    } else {
        format!("{b}/chat/completions")
    }
}

/// Local models can be slow, and long write-ups take minutes: five minutes.
fn local_client() -> Result<reqwest::Client> {
    Ok(LOCAL_CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .user_agent("CVEDeck/0.2")
                .timeout(Duration::from_secs(300))
                .build()
                .unwrap_or_default()
        })
        .clone())
}

/// Text of the first choice of a chat-completions response.
pub fn choice_text(v: &Value) -> String {
    v.get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string()
}

async fn gemini(key: &str, model: &str, user: &str) -> Result<String> {
    let model = if model.is_empty() { "gemini-2.5-flash" } else { model };
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
    );
    let body = json!({
        "systemInstruction": { "parts": [{ "text": SYSTEM_PROMPT }] },
        "contents": [{ "role": "user", "parts": [{ "text": user }] }]
    });
    let resp = client()?.post(&url).json(&body).send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("Gemini error ({status}): {}", err_msg(&v)));
    }
    v.get("candidates")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|p| p.as_array())
        .and_then(|a| a.first())
        .and_then(|p| p.get("text"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("Unexpected Gemini response"))
}

fn err_msg(v: &Value) -> String {
    v.get("error")
        .and_then(|e| e.get("message").and_then(|m| m.as_str()).or_else(|| e.as_str()))
        .unwrap_or("unknown error")
        .to_string()
}
