#!/usr/bin/env node
// Builds packages/kamori-crypto/data/common-passwords-15.bin from a password
// frequency list (one password per line, most frequent first): the first
// 10 000 distinct passwords of at least 15 Unicode scalar values, each as the
// first 6 bytes of SHA-256 of the password in NFC with ASCII letters
// lower-cased, sorted ascending, 60 000 bytes in all. The source and its
// SHA-256 are recorded in data/common-passwords-15.SOURCE.md.
//
// Usage: node scripts/gen-common-passwords.mjs <list.txt> [<out.bin>]

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const COUNT = 10_000;
const MIN_CHARS = 15;
const PREFIX = 6;

const [input, output = 'packages/kamori-crypto/data/common-passwords-15.bin'] = process.argv.slice(2);
if (!input) {
  console.error('usage: node scripts/gen-common-passwords.mjs <list.txt> [<out.bin>]');
  process.exit(2);
}

const bytes = readFileSync(input);
console.log(`source sha256 ${createHash('sha256').update(bytes).digest('hex')}`);
const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);

const asciiLower = (s) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());

const seen = new Set();
const prefixes = new Map();
for (const line of text.split('\n')) {
  if (prefixes.size === COUNT) break;
  const password = line.replace(/\r$/, '');
  // Length counts scalar values after NFC, as check does.
  const key = asciiLower(password.normalize('NFC'));
  if ([...key].length < MIN_CHARS) continue;
  if (seen.has(key)) continue;
  seen.add(key);
  const prefix = createHash('sha256').update(key, 'utf8').digest().subarray(0, PREFIX);
  const hex = prefix.toString('hex');
  // Two passwords sharing 6 bytes of hash count once.
  if (!prefixes.has(hex)) prefixes.set(hex, prefix);
}
if (prefixes.size !== COUNT) {
  console.error(`only ${prefixes.size} passwords of ${MIN_CHARS}+ characters`);
  process.exit(1);
}

const sorted = [...prefixes.keys()].sort();
const out = Buffer.concat(sorted.map((hex) => prefixes.get(hex)));
writeFileSync(output, out);
console.log(`wrote ${out.length} bytes to ${output}, sha256 ${createHash('sha256').update(out).digest('hex')}`);
