chrome.storage.local.get(["lastQrResult"], (data) => {
  const res = data.lastQrResult;
  const el = document.getElementById("content");
  if (!res) return;

  if (!res.success) {
    el.innerHTML = `<div class="box" style="color:#fda4af;">${res.error}</div>`;
    return;
  }

  const findingsHtml = (res.findings || []).map((f) => `<li>${f}</li>`).join("");
  el.innerHTML = `
    <span class="badge ${res.risk_level}">${res.risk_level} (${res.risk_score}/100)</span>
    <div class="box"><b>Payload:</b><br>${res.raw_data}</div>
    <ul>${findingsHtml}</ul>
  `;
});