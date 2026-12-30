// Web Worker solving Torsor Argon2id anti-bot challenges off the main UI thread
// using browser-native vendored @noble/hashes ESM (zero external CDNs, zero bare specifiers).
import { argon2id } from "./lib/noble-hashes/argon2.js";

const MAX_MEMORY_KIB = 65_536;
const MAX_ITERATIONS = 10;
const MAX_LEADING_ZERO_BITS = 20;
const SALT_HEX_RE = /^[0-9a-f]{32}$/;

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function countLeadingZeroBits(bytes) {
  let total = 0;
  for (const b of bytes) {
    if (b === 0) {
      total += 8;
    } else {
      total += Math.clz32(b) - 24;
      break;
    }
  }
  return total;
}

self.onmessage = (event) => {
  try {
    const { salt_hex, memory_kib, iterations, leading_zero_bits } = event.data ?? {};
    if (typeof salt_hex !== "string" || !SALT_HEX_RE.test(salt_hex)) {
      throw new Error("Invalid canonical lowercase 32-hex salt_hex");
    }
    if (!Number.isInteger(memory_kib) || memory_kib < 64 || memory_kib > MAX_MEMORY_KIB) {
      throw new Error("Challenge memory_kib outside safe browser bounds");
    }
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ITERATIONS) {
      throw new Error("Challenge iterations outside safe browser bounds");
    }
    if (
      !Number.isInteger(leading_zero_bits) ||
      leading_zero_bits < 0 ||
      leading_zero_bits > MAX_LEADING_ZERO_BITS
    ) {
      throw new Error("Challenge leading_zero_bits outside safe browser bounds");
    }

    const salt = hexToBytes(salt_hex);
    const encoder = new TextEncoder();
    const startedAt = performance.now();

    let nonce = 0;
    while (true) {
      const password = encoder.encode(`${salt_hex}:${nonce}`);
      const digest = argon2id(password, salt, {
        m: memory_kib,
        t: iterations,
        p: 1,
        dkLen: 32,
      });

      if (countLeadingZeroBits(digest) >= leading_zero_bits) {
        self.postMessage({
          done: true,
          nonce,
          attempts: nonce + 1,
          elapsedMs: Math.round(performance.now() - startedAt),
        });
        return;
      }

      if ((nonce & 3) === 3) {
        self.postMessage({
          done: false,
          attempts: nonce + 1,
          elapsedMs: Math.round(performance.now() - startedAt),
        });
      }
      nonce += 1;
    }
  } catch (err) {
    self.postMessage({ error: String(err?.message ?? err) });
  }
};
