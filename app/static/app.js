const $ = (id) => document.getElementById(id);
let scanResult = null;

function toast(message) {
  const el = $("toast"); el.textContent = message; el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 2600);
}

async function api(path, options = {}) {
  const response = await fetch(path, {headers:{"Content-Type":"application/json"}, ...options});
  if (!response.ok) throw new Error((await response.json()).detail || `Request failed: ${response.status}`);
  return response.json();
}

async function refreshStatus() {
  try {
    const data = await api("/health");
    $("systemStatus").textContent = "All systems operational";
    $("systemDetail").textContent = data.redis ? "Redis + " + data.audit_backend : "Local fallback";
    $("metricBackend").textContent = data.audit_backend === "sqlite" ? "SQLite fallback" : "PostgreSQL";
    $("metricMode").textContent = data.fail_closed ? "Fail-closed" : "Best effort";
    $("metricTtl").textContent = data.vault_ttl_seconds >= 60 ? `${Math.round(data.vault_ttl_seconds/60)}m` : `${data.vault_ttl_seconds}s`;
    $("settingsList").innerHTML = `
      <div class="setting-row"><span>Unavailability policy</span><b>${data.fail_closed ? "Fail-closed" : "Best effort"}</b></div>
      <div class="setting-row"><span>Ephemeral vault backend</span><b>${data.redis ? "Redis" : "In-memory"}</b></div>
      <div class="setting-row"><span>Audit backend</span><b>${data.audit_backend.toUpperCase()}</b></div>
      <div class="setting-row"><span>Vault TTL</span><b>${data.vault_ttl_seconds} seconds</b></div>`;
  } catch (error) { $("systemStatus").textContent = "API unavailable"; }
}

async function runScan() {
  const text = $("messageInput").value.trim();
  if (!text) { toast("Enter a message first"); return; }
  const btn = $("scanBtn"); btn.disabled = true; btn.querySelector("span").textContent="Scanning...";
  try {
    scanResult = await api("/v1/scan", {method:"POST", body:JSON.stringify({text, user_id:"console-user", model:"demo-model"})});
    $("metricCount").textContent = scanResult.count;
    $("originalSummary").textContent = `${text.length} characters`;
    $("originalPreview").textContent = scanResult.original;
    $("detectedSummary").textContent = scanResult.count ? `${scanResult.count} sensitive value${scanResult.count > 1 ? "s" : ""}` : "No PII detected";
    $("tokenPreview").textContent = scanResult.safe_text;
    $("llmPreview").textContent = scanResult.safe_text;
    $("payloadPreview").textContent = JSON.stringify(scanResult.llm_payload, null, 2);

    if (!scanResult.detections.length) {
      $("detectList").innerHTML = '<div class="empty-state"><span>◎</span><p>No sensitive values detected</p></div>';
    } else {
      $("detectList").innerHTML = scanResult.detections.map((item, index) => `
        <div class="entity-row"><b>${index+1}. ${item.type}</b><code>${escapeHtml(item.value)}</code><code class="token">${escapeHtml(item.token)}</code><span>✓</span></div>`).join("");
    }
    toast(scanResult.count ? `${scanResult.count} PII value(s) protected` : "No PII detected");
  } catch (error) { toast(error.message); }
  finally { btn.disabled=false; btn.querySelector("span").textContent="Scan & protect"; }
}

async function sendToLlm() {
  if (!scanResult) { toast("Scan a message first"); return; }
  $("responseText").textContent = "Sending sanitized payload...";
  try {
    const data = await api("/v1/chat/completions", {method:"POST", body:JSON.stringify({...scanResult.llm_payload, user:"console-user"})});
    $("responseText").textContent = typeof data === "string" ? data : JSON.stringify(data);
  } catch (error) {
    $("responseText").textContent = `Blocked: ${error.message}`;
    toast(error.message);
  }
}

async function loadLedger() {
  try {
    const data = await api("/v1/ledger?limit=30");
    $("ledgerList").innerHTML = data.entries.length ? data.entries.map(row => {
      let record = {}; try { record = JSON.parse(row.record); } catch {}
      return `<div class="ledger-row"><code>#${row.id}</code><b>${record.action || "event"}</b><code>${escapeHtml(row.hash)}</code><span>${row.created_at}</span></div>`;
    }).join("") : '<div class="empty-state"><p>No audit entries found</p></div>';
  } catch (error) { toast(error.message); }
}

async function eraseUser() {
  const userId = $("userId").value.trim();
  if (!userId) { toast("Enter a user ID"); return; }
  try {
    const data = await api(`/v1/users/${encodeURIComponent(userId)}/erase`, {method:"POST", body:"{}"});
    $("eraseResult").innerHTML = `<div class="ledger-row"><b>Erasure complete</b><code>${escapeHtml(data.receipt)}</code><span>${data.deleted_tokens} tokens removed</span></div>`;
    toast("Erasure receipt created");
  } catch (error) { toast(error.message); }
}

function escapeHtml(value) {
  return String(value).replace(/[&<>'"]/g, char => ({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;",'"':"&quot;"}[char]));
}

function switchView(name) {
  document.querySelectorAll(".nav-item").forEach(el => el.classList.toggle("active", el.dataset.view === name));
  document.querySelectorAll(".view").forEach(el => el.classList.remove("active"));
  $(name+"View").classList.add("active");
  const titles={console:"Privacy Console",ledger:"Audit Ledger",erasure:"Data Erasure",settings:"Settings"};
  $("pageTitle").textContent=titles[name];
  if(name==="ledger") loadLedger();
}

document.querySelectorAll(".nav-item").forEach(btn => btn.addEventListener("click", () => switchView(btn.dataset.view)));
$("messageInput").addEventListener("input", e => $("charCount").textContent = `${e.target.value.length} characters`);
$("scanBtn").addEventListener("click", runScan);
$("sendBtn").addEventListener("click", sendToLlm);
$("eraseBtn").addEventListener("click", eraseUser);
$("refreshLedger").addEventListener("click", loadLedger);
$("refreshBtn").addEventListener("click", refreshStatus);
$("loadSample").addEventListener("click", () => {$("messageInput").value="Mera Aadhaar 2000-0000-0009 hai. PAN ABCPD1234F hai aur mera mobile 98765-43210 hai. UPI mera pay.user-1@okaxis hai."; $("messageInput").dispatchEvent(new Event("input")); toast("Hinglish sample loaded");});

refreshStatus();
