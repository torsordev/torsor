// Torsor Devnet/Testnet Explorer & Anti-Bot Faucet client (strict XSS-safe DOM updates, zero innerHTML).

const QBITS_PER_TORS = 100_000_000n;
const API_TIMEOUT_MS = 15_000;
const CHALLENGE_TIMEOUT_MS = 100_000;
const AUTO_REFRESH_INTERVAL_MS = 5_000;
const MAX_BACKOFF_INTERVAL_MS = 60_000;
const VISIBILITY_REFRESH_COOLDOWN_MS = 2_000;
let faucetEnabled = false;
let solving = false;
let refreshInFlight = false;
let autoRefreshTimer = null;
let consecutivePollErrors = 0;
let lastRefreshAt = 0;

function formatTors(qbits) {
  try {
    const n = BigInt(qbits);
    if (n < 0n) return "—";
    const whole = n / QBITS_PER_TORS;
    const frac = (n % QBITS_PER_TORS).toString().padStart(8, "0");
    return `${whole}.${frac} TORS`;
  } catch {
    return "—";
  }
}

function formatUtcTimestamp(ts) {
  const num = Number(ts);
  if (!Number.isFinite(num) || num < 0) return "—";
  const d = new Date(num * 1000);
  return Number.isNaN(d.getTime()) ? "—" : d.toISOString().replace("T", " ").slice(0, 19);
}

function shortHash(hex) {
  if (typeof hex !== "string" || hex.length <= 24) return hex || "—";
  return `${hex.slice(0, 14)}…${hex.slice(-10)}`;
}

function syncActionButtons() {
  const faucetBtn = document.getElementById("faucet-submit");
  const txBtn = document.getElementById("tx-submit");
  txBtn.disabled = solving;
  if (!faucetEnabled) {
    faucetBtn.disabled = true;
    faucetBtn.textContent = "Faucet disabled on this network";
  } else {
    faucetBtn.disabled = solving;
    faucetBtn.textContent = solving ? "Solving…" : "Solve Argon2id & Claim";
  }
}

async function apiJson(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), API_TIMEOUT_MS);
  try {
    const headers = new Headers(options.headers || undefined);
    if (options.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const res = await fetch(path, {
      ...options,
      headers,
      signal: controller.signal,
    });
    const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error("Network request timed out (15s)");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function solveArgon2Challenge(challenge, onProgress) {
  return new Promise((resolve, reject) => {
    const worker = new Worker("./argon2.worker.js?v=2", { type: "module" });
    const timer = setTimeout(() => {
      worker.terminate();
      reject(new Error("Argon2id challenge timed out (100s)"));
    }, CHALLENGE_TIMEOUT_MS);

    worker.onmessage = (ev) => {
      const msg = ev.data ?? {};
      if (msg.error) {
        clearTimeout(timer);
        worker.terminate();
        reject(new Error(String(msg.error)));
      } else if (msg.done && Number.isSafeInteger(msg.nonce) && msg.nonce >= 0) {
        clearTimeout(timer);
        worker.terminate();
        resolve(msg);
      } else if (onProgress && Number.isFinite(msg.attempts)) {
        onProgress(msg);
      }
    };
    worker.onerror = (err) => {
      clearTimeout(timer);
      worker.terminate();
      reject(new Error(err.message || "Worker error"));
    };
    worker.postMessage(challenge);
  });
}

function updateSyncPill(syncing) {
  const syncPill = document.getElementById("sync-pill");
  if (!syncPill) return;
  const active = Boolean(syncing);
  syncPill.hidden = !active;
  if (active) {
    syncPill.textContent = "Syncing (IBD)…";
  }
}

async function refreshDashboard({ background = false } = {}) {
  if (refreshInFlight) return;
  refreshInFlight = true;
  const fetchOpts = background ? { priority: "low" } : {};
  try {
    const [status, blocks] = await Promise.all([
      apiJson("/api/v1/status", fetchOpts),
      apiJson("/api/v1/blocks/recent", fetchOpts),
    ]);

    document.getElementById("network-pill").textContent = String(status.network ?? "—");
    updateSyncPill(status.syncing);
    document.getElementById("metric-height").textContent = String(status.tip_height ?? "—");
    document.getElementById("metric-bits").textContent = String(status.difficulty_bits ?? "—");
    document.getElementById("metric-mempool").textContent =
      `${status.mempool_txs ?? 0} tx (${status.mempool_bytes ?? 0} B)`;
    document.getElementById("metric-peers").textContent = String(status.peer_count ?? 0);
    document.getElementById("metric-pow").textContent = `${status.current_challenge_bits ?? 0} bits`;
    document.getElementById("tip-hash-preview").textContent = `Tip: ${shortHash(status.tip_hash)}`;

    faucetEnabled = Boolean(status.faucet_enabled);
    syncActionButtons();
    renderBlocksTable(Array.isArray(blocks) ? blocks : []);
    consecutivePollErrors = 0;
    lastRefreshAt = Date.now();
  } finally {
    refreshInFlight = false;
  }
}

function clearAutoRefreshTimer() {
  if (autoRefreshTimer !== null) {
    window.clearTimeout(autoRefreshTimer);
    autoRefreshTimer = null;
  }
}

function nextAutoRefreshDelayMs() {
  if (consecutivePollErrors <= 0) return AUTO_REFRESH_INTERVAL_MS;
  const shift = Math.min(consecutivePollErrors, 4);
  return Math.min(AUTO_REFRESH_INTERVAL_MS * (1 << shift), MAX_BACKOFF_INTERVAL_MS);
}

function scheduleAutoRefresh() {
  clearAutoRefreshTimer();
  if (document.visibilityState !== "visible") return;
  autoRefreshTimer = window.setTimeout(runBackgroundRefresh, nextAutoRefreshDelayMs());
}

function showPollFailureStatus(err) {
  const pill = document.getElementById("network-pill");
  if (pill) {
    pill.textContent = err && err.status === 429 ? "Rate limited" : "Offline";
  }
  updateSyncPill(false);
}

async function runBackgroundRefresh() {
  autoRefreshTimer = null;
  if (document.visibilityState !== "visible") return;
  try {
    if (!solving && !refreshInFlight) {
      await refreshDashboard({ background: true });
    }
  } catch (err) {
    consecutivePollErrors = Math.min(consecutivePollErrors + 1, 6);
    showPollFailureStatus(err);
  } finally {
    scheduleAutoRefresh();
  }
}

function renderBlocksTable(blocks) {
  const tbody = document.getElementById("blocks-tbody");
  tbody.replaceChildren();

  if (!blocks.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.textContent = "No blocks found.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const b of blocks) {
    const tr = document.createElement("tr");

    const th = document.createElement("th");
    th.scope = "row";
    th.textContent = `#${b.height}`;

    const tdHash = document.createElement("td");
    tdHash.className = "mono";
    tdHash.title = String(b.hash ?? "");
    tdHash.textContent = shortHash(b.hash);

    const tdTx = document.createElement("td");
    tdTx.className = "mono";
    tdTx.textContent = b.pruned ? "pruned" : String(b.tx_count ?? 0);

    const tdSize = document.createElement("td");
    tdSize.className = "mono";
    tdSize.textContent = b.pruned ? "—" : `${b.size_bytes ?? 0} B`;

    const tdBits = document.createElement("td");
    tdBits.className = "mono";
    tdBits.textContent = String(b.bits ?? "—");

    const tdTime = document.createElement("td");
    tdTime.className = "mono";
    tdTime.textContent = formatUtcTimestamp(b.timestamp);

    tr.append(th, tdHash, tdTx, tdSize, tdBits, tdTime);
    tbody.appendChild(tr);
  }
}

document.getElementById("refresh-btn").addEventListener("click", () => {
  refreshDashboard()
    .catch((e) => {
      document.getElementById("faucet-status").textContent = `Network error: ${e.message}`;
    })
    .finally(scheduleAutoRefresh);
});

document.getElementById("faucet-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (solving || !faucetEnabled) return;

  const addrInput = document.getElementById("faucet-addr");
  const out = document.getElementById("faucet-status");

  solving = true;
  syncActionButtons();
  out.textContent = "1/3 Requesting Argon2id challenge from node…";

  try {
    const challenge = await apiJson("/api/v1/challenge", {
      method: "POST",
      body: JSON.stringify({ scope: "faucet" }),
    });
    out.textContent =
      `2/3 Solving Argon2id (${challenge.memory_kib} KiB, ${challenge.leading_zero_bits} bits)…`;

    const solved = await solveArgon2Challenge(challenge, (p) => {
      out.textContent = `2/3 Solving Argon2id… ${p.attempts} attempts (${p.elapsedMs} ms)`;
    });

    out.textContent =
      `3/3 Proof found (nonce=${solved.nonce}, ${solved.elapsedMs} ms). Submitting…`;

    const result = await apiJson("/api/v1/faucet", {
      method: "POST",
      body: JSON.stringify({
        address: addrInput.value.trim(),
        challenge,
        nonce: solved.nonce,
      }),
    });

    out.textContent =
      `Block #${result.block_height} mined (${result.reward_tors} TORS)\nHash: ${result.block_hash}`;
    await refreshDashboard();
  } catch (err) {
    out.textContent = `Rejected: ${err.message}`;
  } finally {
    solving = false;
    syncActionButtons();
  }
});

document.getElementById("utxo-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const addr = document.getElementById("utxo-addr").value.trim();
  const out = document.getElementById("utxo-result");
  if (!addr) {
    out.textContent = "Error: Torsor address required.";
    return;
  }
  out.textContent = "Querying node…";
  try {
    const data = await apiJson(`/api/v1/address/${encodeURIComponent(addr)}/utxos`);
    const utxos = Array.isArray(data.utxos) ? data.utxos : [];
    const totalUtxos = Number.isSafeInteger(data.total_utxo_count) && data.total_utxo_count >= 0
      ? data.total_utxo_count
      : utxos.length;
    const lines = [
      `Network   : ${String(data.network ?? "").replace(/[\r\n]/g, " ")}`,
      `Spendable : ${formatTors(data.spendable_qbits)} (${data.spendable_qbits} qbits)`,
      `Immature  : ${formatTors(data.immature_qbits)} (${data.immature_qbits} qbits)`,
      `UTXOs     : ${totalUtxos}${data.truncated ? ` (showing first ${utxos.length} of ${totalUtxos})` : ""}`,
    ];
    for (const u of utxos.slice(0, 8)) {
      lines.push(
        `  - ${shortHash(u.txid)}:${u.vout} | ${formatTors(u.value_qbits)} | h=${u.height} | ${u.mature ? "mature" : "immature"}`,
      );
    }
    const shown = Math.min(utxos.length, 8);
    if (totalUtxos > shown) {
      lines.push(`  … (+${totalUtxos - shown} more UTXOs)`);
    }
    out.textContent = lines.join("\n");
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  }
});

document.getElementById("tx-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (solving) return;

  const txHex = document.getElementById("tx-hex").value.trim();
  const out = document.getElementById("tx-status");
  if (!/^[0-9a-fA-F]+$/.test(txHex) || txHex.length % 2 !== 0) {
    out.textContent = "Rejected: invalid hexadecimal format.";
    return;
  }

  solving = true;
  syncActionButtons();
  out.textContent = "1/3 Requesting Argon2id challenge…";
  try {
    const challenge = await apiJson("/api/v1/challenge", {
      method: "POST",
      body: JSON.stringify({ scope: "tx" }),
    });
    const solved = await solveArgon2Challenge(challenge, (p) => {
      out.textContent = `2/3 Solving Argon2id… ${p.attempts} attempts (${p.elapsedMs} ms)`;
    });
    const res = await apiJson("/api/v1/tx", {
      method: "POST",
      body: JSON.stringify({
        tx_hex: txHex,
        challenge,
        nonce: solved.nonce,
      }),
    });
    out.textContent = `Status: ${res.status}${res.txid ? `\ntxid: ${res.txid}` : ""}`;
    await refreshDashboard();
  } catch (err) {
    out.textContent = `Rejected: ${err.message}`;
  } finally {
    solving = false;
    syncActionButtons();
  }
});

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") {
    const cooledDown = Date.now() - lastRefreshAt >= VISIBILITY_REFRESH_COOLDOWN_MS;
    if (cooledDown && !solving && !refreshInFlight) {
      refreshDashboard()
        .catch((err) => {
          consecutivePollErrors = Math.min(consecutivePollErrors + 1, 6);
          showPollFailureStatus(err);
        })
        .finally(scheduleAutoRefresh);
    } else {
      scheduleAutoRefresh();
    }
  } else {
    clearAutoRefreshTimer();
  }
});

refreshDashboard()
  .catch((e) => {
    document.getElementById("network-pill").textContent = "Offline";
    updateSyncPill(false);
    document.getElementById("faucet-status").textContent = `Node unreachable: ${e.message}`;
  })
  .finally(scheduleAutoRefresh);
