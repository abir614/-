// Builds the filter from the lists in this repo. Run by GitHub Actions.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";

const BYTES = 8388608, HASHES = 18, mask = BYTES * 8 - 1;
const words = new Uint32Array(BYTES / 4);

function insert(d) {
  let e = 2166136261, s = 16777619;
  for (let i = 0; i < d.length; i++) {
    const c = d.charCodeAt(i) | 32;
    e = Math.imul(e ^ c, 16777619);
    s = Math.imul(s ^ c, 1540483477);
    s = (s << 13) | (s >>> 19);
  }
  e ^= e >>> 16; e = Math.imul(e, 2246822507); e ^= e >>> 13; e = Math.imul(e, 3266489909); e ^= e >>> 16;
  s ^= s >>> 16; s = Math.imul(s, 2246822507); s ^= s >>> 13; s = Math.imul(s, 3266489909); s ^= s >>> 16;
  s = (s | 1) >>> 0; e >>>= 0;
  for (let n = 0; n < HASHES; n++) {
    const bit = (e + Math.imul(n, s)) & mask;
    words[bit >>> 5] |= 1 << (bit & 31);
  }
}

function load(name, totalFile, add) {
  let domains = 0, ips = 0;
  for (const raw of readFileSync(name, "utf8").split("\n")) {
    const line = raw.trim().toLowerCase();
    if (!line || line.startsWith("#")) continue;
    const wild = line.startsWith("*."), d = wild ? line.slice(2) : line;
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(d)) { ips++; continue; }
    if (!/^[^\s\/^|]+\.[^\s\/^|]+$/.test(d) || d.length > 253) throw new Error(`Bad line in ${name}: ${line}`);
    add(d, wild); domains++;
  }
  const expected = Number(readFileSync(totalFile, "utf8").replace(/\D/g, ""));
  if (domains + ips !== expected) throw new Error(`${name}: loaded ${domains + ips}, total file says ${expected}`);
  return { domains, ips };
}

const allowExact = [], allowWild = [], blockExact = [];
const allow = load("whitelist.txt", "total_whitelisted.txt", (d, w) => (w ? allowWild : allowExact).push(d));
const block = load("blocklist.txt", "total_blocked.txt", (d, w) => (w ? insert(d) : blockExact.push(d)));

const bin = Buffer.from(words.buffer);
const file = "filter-" + createHash("sha256").update(bin).digest("hex").slice(0, 12) + ".bin";
mkdirSync("dist", { recursive: true });
writeFileSync("dist/" + file, bin);
const meta = { file, bytes: BYTES, hashes: HASHES, builtAt: new Date().toISOString(),
  blocked: block.domains, whitelisted: allow.domains, ipLines: { blocked: block.ips, whitelisted: allow.ips },
  allowExact, allowWild, blockExact };
writeFileSync("dist/meta.json", JSON.stringify(meta));
console.log({ file, blocked: block, whitelisted: allow });
