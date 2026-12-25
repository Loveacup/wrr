#!/usr/bin/env node
// Zero-dependency ESM adapter for vendored webxtract@0.0.7 (MIT + BSD-2/3 bundled).
// Security invariants: zero network calls, zero process.env reads, zero disk writes,
// hard 10 MiB stdin byte cap, UTF-8 + CRLF->LF normalization, Windows-safe file URL import.

const MAX_STDIN_BYTES = 10 * 1024 * 1024;

function fail(code, message, exitCode = 1) {
  process.stdout.write(JSON.stringify({ ok: false, code, message }) + '\n');
  process.exit(exitCode);
}

const major = Number.parseInt(String(process.versions?.node || '0').split('.')[0], 10);
if (!Number.isFinite(major) || major < 20) {
  fail('node_version_unsupported', `node >= 20 required, got ${process.versions?.node || 'unknown'}`, 2);
}

let url = null;
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--url' && i + 1 < args.length) {
    url = args[++i];
  } else if (args[i].startsWith('--url=')) {
    url = args[i].slice('--url='.length);
  } else if (args[i] === '--version') {
    const modUrl = new URL('./vendor/webxtract/dist/index.js', import.meta.url);
    const mod = await import(modUrl);
    process.stdout.write(JSON.stringify({ ok: true, modelVersion: mod.modelVersion || null, node: process.versions.node }) + '\n');
    process.exit(0);
  }
}

const chunks = [];
let totalBytes = 0;
try {
  for await (const chunk of process.stdin) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    totalBytes += buf.length;
    if (totalBytes > MAX_STDIN_BYTES) {
      fail('input_too_large', `stdin exceeds ${MAX_STDIN_BYTES} bytes`, 2);
    }
    chunks.push(buf);
  }
} catch (err) {
  fail('stdin_read_error', String(err?.message || err), 1);
}

const html = Buffer.concat(chunks, totalBytes).toString('utf8').replace(/\r\n/g, '\n');
if (!html.trim()) {
  fail('empty_input', 'stdin HTML is empty', 1);
}

let extractFn;
try {
  const modUrl = new URL('./vendor/webxtract/dist/index.js', import.meta.url);
  const mod = await import(modUrl);
  extractFn = mod.extract;
  if (typeof extractFn !== 'function') {
    fail('invalid_vendor_module', 'webxtract extract() export missing', 1);
  }
} catch (err) {
  fail('vendor_load_error', String(err?.message || err), 1);
}

try {
  const opts = { formats: ['text', 'markdown'], frontmatter: false };
  if (url && typeof url === 'string' && url.trim()) {
    opts.url = url.trim();
  }
  const res = await extractFn(html, opts);
  const out = {
    ok: true,
    modelVersion: res.modelVersion ?? null,
    isArticle: typeof res.isArticle === 'boolean' ? res.isArticle : null,
    isArticleConfidence: typeof res.isArticleConfidence === 'number' ? res.isArticleConfidence : null,
    extractorType: res.extractorType ?? null,
    title: res.title ?? null,
    authors: Array.isArray(res.authors) ? res.authors.filter((a) => typeof a === 'string' && a.trim()) : [],
    publishedAt: res.publishedAt ?? null,
    publishedAtRaw: res.publishedAtRaw ?? null,
    markdown: typeof res.markdown === 'string' ? res.markdown.replace(/\r\n/g, '\n') : '',
    bodyText: typeof res.bodyText === 'string' ? res.bodyText.replace(/\r\n/g, '\n') : '',
  };
  process.stdout.write(JSON.stringify(out) + '\n');
} catch (err) {
  const code = typeof err?.code === 'string' ? err.code : 'extract_error';
  fail(code, String(err?.message || err), 1);
}
