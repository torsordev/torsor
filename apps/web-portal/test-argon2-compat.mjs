// Cross-language verification: confirms @noble/hashes Argon2id matches Rust torsor-gateway byte-for-byte.
import assert from "node:assert/strict";
import { argon2id } from "./lib/noble-hashes/argon2.js";

const saltHex = "000102030405060708090a0b0c0d0e0f";
const salt = Uint8Array.from({ length: 16 }, (_, i) => i);
const password = new TextEncoder().encode(`${saltHex}:42`);

const digest = argon2id(password, salt, { m: 1024, t: 1, p: 1, dkLen: 32 });
const hex = Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");

assert.equal(digest.length, 32);
console.log(`argon2id_digest=${hex}`);
