const state = {
  presets: [],
  currentAnalysis: null,
  timelineMode: "unsafe",
};

const els = {
  presetSelect: document.getElementById("presetSelect"),
  titleInput: document.getElementById("titleInput"),
  sqlInput: document.getElementById("sqlInput"),
  longQuerySlider: document.getElementById("longQuerySlider"),
  longQueryValue: document.getElementById("longQueryValue"),
  qpsSlider: document.getElementById("qpsSlider"),
  qpsValue: document.getElementById("qpsValue"),
  persistToggle: document.getElementById("persistToggle"),
  analyzeBtn: document.getElementById("analyzeBtn"),
  storageIndicator: document.getElementById("storageIndicator"),
  metricScore: document.getElementById("metricScore"),
  metricLock: document.getElementById("metricLock"),
  metricOutage: document.getElementById("metricOutage"),
  metricBlocked: document.getElementById("metricBlocked"),
  timelineCanvas: document.getElementById("timelineCanvas"),
  conflictSummary: document.getElementById("conflictSummary"),
  findingsBody: document.getElementById("findingsBody"),
  safeSqlOutput: document.getElementById("safeSqlOutput"),
  copySafeBtn: document.getElementById("copySafeBtn"),
  catalogMeta: document.getElementById("catalogMeta"),
  catalogBody: document.getElementById("catalogBody"),
  historyBody: document.getElementById("historyBody"),
  segButtons: document.querySelectorAll(".seg-opt"),
};

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function riskClass(level) {
  if (level === "critical") return "risk-critical";
  if (level === "high") return "risk-high";
  if (level === "moderate" || level === "medium") return "risk-moderate";
  return "risk-safe";
}

function renderTimeline() {
  const analysis = state.currentAnalysis;
  if (!analysis) return;

  const sim = analysis.simulation[state.timelineMode];
  const windowSec = analysis.simulation.window_sec;

  const lanesHtml = sim.lanes
    .map((lane) => {
      const segsHtml = lane.segments
        .map((seg) => {
          const leftPct = Math.max(0, (seg.start / windowSec) * 100);
          const widthPct = Math.max(0.8, ((seg.end - seg.start) / windowSec) * 100);
          return `<div class="lane-seg seg-${seg.state}" style="left:${leftPct}%;width:${widthPct}%" title="${escapeHtml(seg.state)}: ${seg.start}s to ${seg.end}s"></div>`;
        })
        .join("");

      return `
        <div class="lane">
          <div class="lane-label">
            <span>${escapeHtml(lane.label)}</span>
          </div>
          <div class="lane-track">${segsHtml}</div>
        </div>
      `;
    })
    .join("");

  const axisHtml = `
    <div class="time-axis">
      <span>0s</span><span>2s</span><span>4s</span><span>6s</span><span>8s</span><span>10s</span>
    </div>
  `;

  els.timelineCanvas.innerHTML = lanesHtml + axisHtml;

  els.metricOutage.textContent = `${sim.outage_window_sec.toFixed(1)}s`;
  els.metricBlocked.textContent = sim.total_blocked_requests.toLocaleString();

  if (state.timelineMode === "unsafe") {
    if (sim.outage_window_sec > 0) {
      els.conflictSummary.textContent =
        `Because the migration requests ${analysis.highest_lock_mode} at T=1.0s without an adequate timeout guard, ` +
        `incoming traffic queues behind it for ${sim.outage_window_sec.toFixed(1)}s, stalling roughly ${sim.total_blocked_requests.toLocaleString()} requests.`;
    } else {
      els.conflictSummary.textContent =
        "No concurrent reads or writes are blocked in this simulation window.";
    }
  } else {
    if (sim.ddl_aborted) {
      els.conflictSummary.textContent =
        `With SET lock_timeout = '2s' and online DDL steps, the migration aborts cleanly after ${sim.ddl_wait_sec.toFixed(1)}s instead of triggering a cascading outage.`;
    } else {
      els.conflictSummary.textContent =
        "Rewritten with non-blocking online DDL patterns, keeping read and write pools flowing with zero queue cascade.";
    }
  }
}

function renderAnalysis(analysis) {
  state.currentAnalysis = analysis;

  els.metricScore.textContent = `${analysis.blast_score}/100`;
  els.metricScore.className = `metric-big ${riskClass(analysis.risk_level)}`;
  els.metricLock.textContent = analysis.highest_lock_mode;

  renderTimeline();

  els.findingsBody.innerHTML = analysis.statements
    .map(
      (stmt) => `
      <tr>
        <td class="mono-cell">${stmt.index}</td>
        <td class="mono-cell">${escapeHtml(stmt.target_table)}</td>
        <td class="mono-cell">${escapeHtml(stmt.lock_mode)}</td>
        <td><span class="status-text ${riskClass(stmt.severity)}">${escapeHtml(stmt.severity)}</span></td>
        <td>
          <strong>${escapeHtml(stmt.title)}</strong>
          <div>${escapeHtml(stmt.explanation)}</div>
          <code class="stmt-sql-preview">${escapeHtml(stmt.sql)}</code>
        </td>
      </tr>
    `
    )
    .join("");

  els.safeSqlOutput.textContent = analysis.safe_sql_rewrite;
}

async function runAnalyze({ persist = true } = {}) {
  const sql = els.sqlInput.value.trim();
  if (!sql) return;

  els.analyzeBtn.disabled = true;
  els.analyzeBtn.textContent = "Analyzing...";

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: els.titleInput.value.trim() || "Untitled migration",
        sql,
        long_query_sec: parseFloat(els.longQuerySlider.value),
        qps: parseInt(els.qpsSlider.value, 10),
        persist,
      }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || "Analysis failed");
    }
    const data = await res.json();
    renderAnalysis(data.analysis);
    if (persist) {
      await Promise.all([loadHistory(), loadCatalog()]);
    }
  } catch (err) {
    els.conflictSummary.textContent = `Error: ${err.message}`;
  } finally {
    els.analyzeBtn.disabled = false;
    els.analyzeBtn.textContent = "Analyze migration";
  }
}

async function loadHistory() {
  const res = await fetch("/api/audits?limit=10");
  const data = await res.json();
  els.storageIndicator.textContent =
    data.storage_mode === "postgres" ? "BranchLah PostgreSQL" : "In-memory mode";

  if (!data.audits.length) {
    els.historyBody.innerHTML =
      '<tr><td colspan="5">No persisted audits yet. Run an analysis to record it.</td></tr>';
    return;
  }

  els.historyBody.innerHTML = data.audits
    .map((item) => {
      const ts = new Date(item.created_at).toLocaleString();
      return `
        <tr class="history-row" data-sql="${escapeHtml(item.sql_input)}" data-title="${escapeHtml(item.title)}">
          <td><strong>${escapeHtml(item.title)}</strong></td>
          <td class="mono-cell">${escapeHtml(item.highest_lock_mode)}</td>
          <td class="mono-cell ${riskClass(item.risk_level)}">${item.blast_score}/100</td>
          <td class="mono-cell">${Number(item.outage_window_sec).toFixed(1)}s</td>
          <td class="mono-cell">${escapeHtml(ts)}</td>
        </tr>
      `;
    })
    .join("");

  els.historyBody.querySelectorAll(".history-row").forEach((row) => {
    row.addEventListener("click", () => {
      els.titleInput.value = row.dataset.title || "";
      els.sqlInput.value = row.dataset.sql || "";
      runAnalyze({ persist: false });
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
  });
}

async function loadCatalog() {
  const res = await fetch("/api/catalog");
  const data = await res.json();
  if (!data.connected) {
    els.catalogMeta.textContent = "Connect DATABASE_URL to inspect live PostgreSQL tables.";
    els.catalogBody.innerHTML = '<tr><td colspan="3">No live database connected.</td></tr>';
    return;
  }

  els.catalogMeta.textContent = `${data.database} (${data.version})`;
  if (!data.tables.length) {
    els.catalogBody.innerHTML = '<tr><td colspan="3">No user tables in public schema yet.</td></tr>';
    return;
  }

  els.catalogBody.innerHTML = data.tables
    .map(
      (t) => `
      <tr>
        <td class="mono-cell">${escapeHtml(t.table_name)}</td>
        <td class="mono-cell">${Number(t.live_rows).toLocaleString()}</td>
        <td class="mono-cell">${escapeHtml(t.total_size)}</td>
      </tr>
    `
    )
    .join("");
}

function applyPreset(preset) {
  els.titleInput.value = preset.title;
  els.sqlInput.value = preset.sql;
  els.longQuerySlider.value = preset.long_query_sec;
  els.longQueryValue.textContent = `${preset.long_query_sec.toFixed(1)}s`;
  els.qpsSlider.value = preset.qps;
  els.qpsValue.textContent = `${preset.qps} QPS`;
}

async function init() {
  const res = await fetch("/api/presets");
  const data = await res.json();
  state.presets = data.presets;

  els.presetSelect.innerHTML = state.presets
    .map((p, idx) => `<option value="${idx}">${escapeHtml(p.label)}</option>`)
    .join("");

  applyPreset(state.presets[0]);

  els.presetSelect.addEventListener("change", (e) => {
    const preset = state.presets[Number(e.target.value)];
    if (preset) {
      applyPreset(preset);
      runAnalyze({ persist: false });
    }
  });

  els.longQuerySlider.addEventListener("input", () => {
    els.longQueryValue.textContent = `${parseFloat(els.longQuerySlider.value).toFixed(1)}s`;
  });

  els.qpsSlider.addEventListener("input", () => {
    els.qpsValue.textContent = `${els.qpsSlider.value} QPS`;
  });

  els.analyzeBtn.addEventListener("click", () => {
    runAnalyze({ persist: els.persistToggle.checked });
  });

  els.segButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      state.timelineMode = btn.dataset.mode;
      els.segButtons.forEach((b) => {
        const active = b.dataset.mode === state.timelineMode;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", String(active));
      });
      renderTimeline();
    });
  });

  els.copySafeBtn.addEventListener("click", async () => {
    if (!els.safeSqlOutput.textContent) return;
    await navigator.clipboard.writeText(els.safeSqlOutput.textContent);
    els.copySafeBtn.textContent = "Copied";
    setTimeout(() => {
      els.copySafeBtn.textContent = "Copy SQL";
    }, 1500);
  });

  await Promise.all([runAnalyze({ persist: false }), loadHistory(), loadCatalog()]);
}

init();
