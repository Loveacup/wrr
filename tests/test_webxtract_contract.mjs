import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const adapterPath = path.join(repoRoot, 'tools', 'webxtract_extract.mjs');
const vendorIndexPath = path.join(repoRoot, 'tools', 'vendor', 'webxtract', 'dist', 'index.js');

test('vendored dist/index.js statically imports only node:zlib', () => {
  const src = readFileSync(vendorIndexPath, 'utf8');
  const importStmts = [...src.matchAll(/\bimport\s*\{[^}]*\}\s*from\s*["']([^"']+)["']/g)].map((m) => m[1]);
  assert.ok(importStmts.length >= 1, 'expected node:zlib import');
  for (const mod of importStmts) {
    assert.equal(mod, 'node:zlib', `unexpected import module: ${mod}`);
  }
  assert.equal(/\brequire\s*\(/.test(src), false, 'unexpected require() call');
  for (const forbidden of [
    'node:http',
    'node:https',
    'node:fs',
    'node:net',
    'node:child_process',
    'node:os',
    'child_process',
    'playwright',
    'puppeteer',
    'purify.es.mjs',
  ]) {
    assert.equal(src.includes(forbidden), false, `forbidden reference found: ${forbidden}`);
  }
});

test('adapter extracts English article HTML with CRLF normalization', () => {
  const html = [
    '<!doctype html><html><head><title>Rust Async Guide</title>',
    '<meta property="article:published_time" content="2026-10-01T10:00:00Z">',
    '<meta name="author" content="Alice Example"></head>',
    '<body><header><nav>Top Nav Menu Noise</nav></header>',
    '<article><h1>Rust Async Guide</h1>',
    '<p>Tokio provides a reliable async runtime for Rust network services. '.repeat(8) + '</p>',
    '<p>Channels and structured concurrency simplify backpressure and cancellation. '.repeat(8) + '</p>',
    '</article><footer>Footer Noise</footer></body></html>',
  ].join('\r\n');

  const proc = spawnSync(process.execPath, [adapterPath, '--url', 'https://example.org/rust-async'], {
    input: html,
    encoding: 'utf8',
    timeout: 8000,
  });
  assert.equal(proc.status, 0, proc.stderr || proc.stdout);
  const res = JSON.parse(proc.stdout);
  assert.equal(res.ok, true);
  assert.ok(res.modelVersion, 'expected modelVersion');
  assert.equal(typeof res.isArticle, 'boolean');
  assert.equal(typeof res.isArticleConfidence, 'number');
  assert.ok(res.extractorType, 'expected extractorType');
  assert.ok(res.markdown.includes('Tokio provides a reliable async runtime'), res.markdown);
  assert.equal(res.markdown.includes('\r'), false, 'CRLF must be normalized to LF');
});

test('adapter extracts Chinese article HTML cleanly', () => {
  const html = `<!doctype html><html lang="zh-CN"><head><title>分布式网关架构设计</title></head><body><article><h1>分布式网关架构设计</h1><p>${'声明式路由配置支持零重启热加载与按调用方分域鉴权，确保生产环境稳定可靠。'.repeat(10)}</p></article></body></html>`;
  const proc = spawnSync(process.execPath, [adapterPath, '--url', 'https://example.org/zh-gateway'], {
    input: html,
    encoding: 'utf8',
    timeout: 8000,
  });
  assert.equal(proc.status, 0, proc.stderr || proc.stdout);
  const res = JSON.parse(proc.stdout);
  assert.equal(res.ok, true);
  assert.ok(res.markdown.includes('声明式路由配置'), res.markdown);
});

test('adapter preserves text on non-article page and enforces 10 MiB stdin cap', () => {
  const navHtml = `<html><head><title>Directory Listing</title></head><body><ul><li><a href="/a">Alpha Item</a></li><li><a href="/b">Beta Item</a></li></ul><p>${'Catalog listing text for verification. '.repeat(12)}</p></body></html>`;
  const okProc = spawnSync(process.execPath, [adapterPath, '--url', 'https://example.org/dir'], {
    input: navHtml,
    encoding: 'utf8',
    timeout: 8000,
  });
  assert.equal(okProc.status, 0, okProc.stderr || okProc.stdout);
  const okRes = JSON.parse(okProc.stdout);
  assert.equal(okRes.ok, true);
  assert.ok((okRes.markdown || okRes.bodyText).length > 0);

  const oversized = Buffer.alloc(10 * 1024 * 1024 + 64, 0x41);
  const capProc = spawnSync(process.execPath, [adapterPath], {
    input: oversized,
    encoding: 'utf8',
    timeout: 8000,
  });
  assert.equal(capProc.status, 2, capProc.stdout);
  const capRes = JSON.parse(capProc.stdout);
  assert.equal(capRes.ok, false);
  assert.equal(capRes.code, 'input_too_large');
});
