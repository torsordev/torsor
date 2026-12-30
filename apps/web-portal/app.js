// Torsor Devnet/Testnet Explorer & Anti-Bot Faucet client (strict XSS-safe DOM updates, zero innerHTML).

const QBITS_PER_TORS = 100_000_000n;
const API_TIMEOUT_MS = 15_000;
const CHALLENGE_TIMEOUT_MS = 100_000;
let faucetEnabled = false;
let solving = false;

function formatTors(qbits) {
  try {
    const n = BigInt(qbits);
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
    faucetBtn.textContent = "Faucet désactivé sur ce réseau";
  } else {
    faucetBtn.disabled = solving;
    faucetBtn.textContent = solving ? "Résolution en cours…" : "Résoudre Argon2id & Réclamer";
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
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error("Délai réseau dépassé (15 s)");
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
      reject(new Error("Délai dépassé lors de la résolution du défi Argon2id (100 s)"));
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

async function refreshDashboard() {
  const [status, blocks] = await Promise.all([
    apiJson("/api/v1/status"),
    apiJson("/api/v1/blocks/recent"),
  ]);

  document.getElementById("network-pill").textContent = String(status.network ?? "—");
  document.getElementById("metric-height").textContent = String(status.tip_height ?? "—");
  document.getElementById("metric-bits").textContent = String(status.difficulty_bits ?? "—");
  document.getElementById("metric-mempool").textContent =
    `${status.mempool_txs ?? 0} tx (${status.mempool_bytes ?? 0} o)`;
  document.getElementById("metric-peers").textContent = String(status.peer_count ?? 0);
  document.getElementById("metric-pow").textContent = `${status.current_challenge_bits ?? 0} bits`;
  document.getElementById("tip-hash-preview").textContent = `Tip: ${shortHash(status.tip_hash)}`;

  faucetEnabled = Boolean(status.faucet_enabled);
  syncActionButtons();
  renderBlocksTable(Array.isArray(blocks) ? blocks : []);
}

function renderBlocksTable(blocks) {
  const tbody = document.getElementById("blocks-tbody");
  tbody.replaceChildren();

  if (!blocks.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.textContent = "Aucun bloc trouvé.";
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
    tdTx.textContent = b.pruned ? "élagué" : String(b.tx_count ?? 0);

    const tdSize = document.createElement("td");
    tdSize.className = "mono";
    tdSize.textContent = b.pruned ? "—" : `${b.size_bytes ?? 0} o`;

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
  refreshDashboard().catch((e) => {
    document.getElementById("faucet-status").textContent = `Erreur réseau : ${e.message}`;
  });
});

document.getElementById("faucet-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (solving || !faucetEnabled) return;

  const addrInput = document.getElementById("faucet-addr");
  const out = document.getElementById("faucet-status");

  solving = true;
  syncActionButtons();
  out.textContent = "1/3 Demande de défi Argon2id au nœud…";

  try {
    const challenge = await apiJson("/api/v1/challenge", {
      method: "POST",
      body: JSON.stringify({ scope: "faucet" }),
    });
    out.textContent =
      `2/3 Résolution Argon2id (${challenge.memory_kib} KiB, ${challenge.leading_zero_bits} bits)…`;

    const solved = await solveArgon2Challenge(challenge, (p) => {
      out.textContent = `2/3 Résolution Argon2id… ${p.attempts} essais (${p.elapsedMs} ms)`;
    });

    out.textContent =
      `3/3 Preuve trouvée (nonce=${solved.nonce}, ${solved.elapsedMs} ms). Soumission…`;

    const result = await apiJson("/api/v1/faucet", {
      method: "POST",
      body: JSON.stringify({
        address: addrInput.value.trim(),
        challenge,
        nonce: solved.nonce,
      }),
    });

    out.textContent =
      `Bloc #${result.block_height} miné (${result.reward_tors} TORS)\nHash: ${result.block_hash}`;
    await refreshDashboard();
  } catch (err) {
    out.textContent = `Refusé : ${err.message}`;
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
    out.textContent = "Erreur : adresse Torsor requise.";
    return;
  }
  out.textContent = "Interrogation du nœud…";
  try {
    const data = await apiJson(`/api/v1/address/${encodeURIComponent(addr)}/utxos`);
    const utxos = Array.isArray(data.utxos) ? data.utxos : [];
    const lines = [
      `Réseau     : ${data.network}`,
      `Dépensable : ${formatTors(data.spendable_qbits)} (${data.spendable_qbits} qbits)`,
      `Immature   : ${formatTors(data.immature_qbits)} (${data.immature_qbits} qbits)`,
      `UTXOs      : ${utxos.length}${data.truncated ? " (liste tronquée côté serveur)" : ""}`,
    ];
    for (const u of utxos.slice(0, 8)) {
      lines.push(
        `  - ${shortHash(u.txid)}:${u.vout} | ${formatTors(u.value_qbits)} | h=${u.height} | ${u.mature ? "mature" : "immature"}`,
      );
    }
    if (utxos.length > 8) {
      lines.push(`  … (+${utxos.length - 8} UTXO supplémentaires)`);
    }
    out.textContent = lines.join("\n");
  } catch (err) {
    out.textContent = `Erreur : ${err.message}`;
  }
});

document.getElementById("tx-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (solving) return;

  const txHex = document.getElementById("tx-hex").value.trim();
  const out = document.getElementById("tx-status");
  if (!/^[0-9a-fA-F]+$/.test(txHex) || txHex.length % 2 !== 0) {
    out.textContent = "Rejeté : format hexadécimal invalide.";
    return;
  }

  solving = true;
  syncActionButtons();
  out.textContent = "1/3 Demande de défi Argon2id…";
  try {
    const challenge = await apiJson("/api/v1/challenge", {
      method: "POST",
      body: JSON.stringify({ scope: "tx" }),
    });
    const solved = await solveArgon2Challenge(challenge, (p) => {
      out.textContent = `2/3 Résolution Argon2id… ${p.attempts} essais (${p.elapsedMs} ms)`;
    });
    const res = await apiJson("/api/v1/tx", {
      method: "POST",
      body: JSON.stringify({
        tx_hex: txHex,
        challenge,
        nonce: solved.nonce,
      }),
    });
    out.textContent = `Statut: ${res.status}${res.txid ? `\ntxid: ${res.txid}` : ""}`;
    await refreshDashboard();
  } catch (err) {
    out.textContent = `Rejeté : ${err.message}`;
  } finally {
    solving = false;
    syncActionButtons();
  }
});

refreshDashboard().catch((e) => {
  document.getElementById("network-pill").textContent = "Hors-ligne";
  document.getElementById("faucet-status").textContent = `Nœud injoignable : ${e.message}`;
});
