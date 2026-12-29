#!/usr/bin/env node
// Permanent zero-dependency Chromium L1 browser gate for graft Web UI.
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const cleanEnv = { ...process.env, GIT_TERMINAL_PROMPT: '0' };
for (const k of ['http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY']) delete cleanEnv[k];

function findBin(envKey, candidates) {
  if (process.env[envKey]) return process.env[envKey];
  for (const c of candidates.filter(Boolean)) {
    if (c.includes('/')) { try { fs.accessSync(c, fs.constants.X_OK); return c; } catch {} }
    else {
      const r = spawnSync('which', [c], { encoding: 'utf8' });
      if (r.status === 0 && r.stdout.trim()) return r.stdout.trim().split('\n')[0];
    }
  }
  throw new Error(`Missing ${envKey}; tried: ${candidates.filter(Boolean).join(', ')}`);
}

const freePort = () => new Promise((res, rej) => {
  const s = net.createServer();
  s.once('error', rej).listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); });
});

function git(cwd, args) {
  const r = spawnSync('git', args, { cwd, env: cleanEnv, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr || r.stdout}`);
}

async function waitFor(fn, label, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { const v = await fn(); if (v) return v; } catch {}
    await new Promise(r => setTimeout(r, 80));
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function connectCdp(port) {
  const wsUrl = await waitFor(async () => {
    const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    return list.find(t => t.type === 'page' && t.webSocketDebuggerUrl)?.webSocketDebuggerUrl;
  }, 'CDP page target');
  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let nextId = 1;
  const pending = new Map(), errors = [];
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const { res, rej } = pending.get(m.id); pending.delete(m.id);
      m.error ? rej(new Error(m.error.message)) : res(m.result);
    } else if (m.method === 'Runtime.consoleAPICalled' && m.params?.type === 'error') {
      errors.push((m.params.args || []).map(a => a.value ?? a.description ?? '').join(' '));
    } else if (m.method === 'Runtime.exceptionThrown') {
      errors.push(m.params?.exceptionDetails?.exception?.description || m.params?.exceptionDetails?.text || 'exception');
    }
  };
  const send = (method, params = {}) => new Promise((res, rej) => {
    const id = nextId++; pending.set(id, { res, rej });
    ws.send(JSON.stringify({ id, method, params }));
  });
  return { send, errors, close: () => ws.close() };
}

const AUDIT_FN = String(async (isMobile) => {
  await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
  const cv = document.createElement('canvas'); cv.width = cv.height = 1;
  const ctx = cv.getContext('2d', { willReadFrequently: true });
  const parse = c => { ctx.clearRect(0, 0, 1, 1); ctx.fillStyle = '#00000000'; ctx.fillStyle = c; ctx.fillRect(0, 0, 1, 1); const d = ctx.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const over = (fg, bg) => [0, 1, 2].map(i => fg[i] * fg[3] + bg[i] * (1 - fg[3]));
  const lum = rgb => { const c = rgb.map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
  const ratio = (a, b) => { const l1 = lum(a), l2 = lum(b); return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05); };
  const resolvedBg = el => {
    const chain = []; for (let n = el; n; n = n.parentElement) chain.push(n);
    let bg = parse(getComputedStyle(document.body).backgroundColor).slice(0, 3);
    for (let i = chain.length - 1; i >= 0; i--) { const cs = getComputedStyle(chain[i]), c = parse(cs.backgroundColor); if (c[3] > 0) bg = over([c[0], c[1], c[2], c[3] * Number(cs.opacity)], bg); }
    return bg;
  };
  const effOpacity = el => { let o = 1; for (let n = el; n; n = n.parentElement) o *= Number(getComputedStyle(n).opacity); return o; };
  const vis = el => { const cs = getComputedStyle(el), r = el.getBoundingClientRect(); return r.width >= 1 && r.height >= 1 && cs.display !== 'none' && cs.visibility !== 'hidden' && effOpacity(el) > 0 && !el.closest('[hidden],.sr-only'); };
  const overflow = Math.max(0, Math.round(document.documentElement.scrollWidth - window.innerWidth));
  const autospaceFails = [], contrastVeto = [], contrastAaFail = [], touchVeto = [], touchWarn = [], codeWrapFails = [];
  const htmlAs = getComputedStyle(document.documentElement).getPropertyValue('text-autospace').trim();
  if (htmlAs !== 'normal') autospaceFails.push(`html=${htmlAs || 'unset'}`);
  for (const el of document.querySelectorAll('code,pre')) {
    if (!vis(el)) continue;
    const v = getComputedStyle(el).getPropertyValue('text-autospace').trim();
    if (v !== 'no-autospace') { autospaceFails.push(`${el.tagName.toLowerCase()}=${v || 'unset'}`); break; }
  }
  for (const el of document.querySelectorAll('*')) {
    if (!vis(el) || !Array.from(el.childNodes).some(n => n.nodeType === 3 && n.textContent.trim())) continue;
    const cs = getComputedStyle(el), fgRaw = parse(cs.color), bg = resolvedBg(el);
    const cr = ratio(over([fgRaw[0], fgRaw[1], fgRaw[2], fgRaw[3] * effOpacity(el)], bg), bg);
    const sz = parseFloat(cs.fontSize), fw = parseFloat(cs.fontWeight) || 400;
    const large = sz >= 24 || (sz >= 18.66 && fw >= 700);
    const cls = typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/).join('.') : '';
    const tag = `${el.tagName.toLowerCase()}${cls}("${el.textContent.trim().slice(0, 22)}")=${cr.toFixed(2)}`;
    if (cr < 3.0) contrastVeto.push(tag); else if (!large && cr < 4.5) contrastAaFail.push(tag);
  }
  if (isMobile) {
    for (const el of document.querySelectorAll('.tab,.btn,.icon-btn,.filter-chip,.topbar a,.repo-name a,.tree-name a,.crumbs a,.ref-select,.search-input')) {
      if (!vis(el)) continue;
      const r = el.getBoundingClientRect(), m = Math.min(r.width, r.height);
      const tag = `${el.tagName.toLowerCase()}.${(el.className || '').trim().split(/\s+/)[0] || ''}("${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 18)}")=${Math.round(r.width)}x${Math.round(r.height)}`;
      if (m < 28) touchVeto.push(tag); else if (m < 44) touchWarn.push(tag);
    }
  }
  for (const el of document.querySelectorAll('.md :not(pre) > code')) {
    if (!vis(el)) continue;
    const box = el.closest('.md').getBoundingClientRect(), r = el.getBoundingClientRect();
    if (r.right > box.right + 2) codeWrapFails.push(`overflow:${el.textContent.slice(0, 24)}`);
    if (el.textContent.length <= 24 && el.getClientRects().length > 1) codeWrapFails.push(`split:${el.textContent}`);
  }
  return { overflow, autospaceFails, contrastVeto, contrastAaFail, touchVeto, touchWarn, codeWrapFails };
});

async function main() {
  if (typeof WebSocket !== 'function') throw new Error('Node >= 22 required for native WebSocket');
  const graftdBin = findBin('GRAFTD_BIN', [
    process.env.CARGO_TARGET_DIR && path.join(process.env.CARGO_TARGET_DIR, 'debug/graftd'),
    process.env.CARGO_TARGET_DIR && path.join(process.env.CARGO_TARGET_DIR, 'release/graftd'),
    'target/debug/graftd', 'target/release/graftd', 'graftd',
  ]);
  const chromiumBin = findBin('CHROMIUM_BIN', ['/home/tiger/.local/bin/chromium', 'chromium', 'chromium-browser', 'google-chrome']);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'graft-ui-l1-'));
  const dataDir = path.join(tmp, 'data'), seedDir = path.join(tmp, 'seed'), chromeDir = path.join(tmp, 'chrome');
  fs.mkdirSync(dataDir); fs.mkdirSync(seedDir); fs.mkdirSync(chromeDir);
  const token = 'ui-l1-admin-token-0001', tokensPath = path.join(tmp, 'tokens.json');
  fs.writeFileSync(tokensPath, JSON.stringify([{
    id: 'tok-l1', token_sha256: createHash('sha256').update(token).digest('hex'),
    principal: { kind: 'human', login: 'l1-admin', role: 'admin' }, role: 'admin', repos: [], status: 'active', created_at: '2026-01-01T00:00:00Z',
  }]));
  const [port, cdpPort] = await Promise.all([freePort(), freePort()]);
  const graftd = spawn(graftdBin, ['--role', 'all-in-one', '--listen', `127.0.0.1:${port}`, '--data-dir', dataDir, '--tokens-file', tokensPath, '--auth-mode', 'strict', '--maintenance-interval', '0', '--shadow-interval', '0'], { env: cleanEnv, stdio: 'ignore' });
  const chrome = spawn(chromiumBin, ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run', '--no-default-browser-check', '--no-proxy-server', `--user-data-dir=${chromeDir}`, `--remote-debugging-port=${cdpPort}`, 'about:blank'], { stdio: 'ignore' });
  try {
    await waitFor(async () => (await fetch(`http://127.0.0.1:${port}/healthz`)).ok, 'graftd /healthz');
    const cr = await fetch(`http://127.0.0.1:${port}/api/v1/repos`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ owner: 'uiowner', name: 'webdemo', default_branch: 'main', mode: 'primary' }) });
    if (!cr.ok) throw new Error(`create repo failed: ${cr.status}`);
    fs.mkdirSync(path.join(seedDir, 'src'));
    fs.writeFileSync(path.join(seedDir, 'src/main.rs'), 'fn main() { println!("hi"); }\n');
    fs.writeFileSync(path.join(seedDir, 'README.md'), [
      '# Graft UI L1 校验', '',
      'Graft 是一款去中心化 Git 平台，支持 `text-autospace`、`CARGO_TARGET_DIR` 与 `web_ui.html` 单文件渲染，同时验证长标识 `very_long_repository_configuration_identifier_mobile_wrap_check_123456` 在窄屏下不会横向溢出。', '',
      '```rust', '// contrast check for comment and number tokens', 'pub fn answer() -> u32 { 42 }', '```', '',
      '```poetry', '床前明月光，疑是地上霜。', '举头望明月，低头思故乡。', '```', '',
    ].join('\n'));
    git(seedDir, ['init', '-b', 'main']); git(seedDir, ['add', '.']);
    git(seedDir, ['-c', 'user.name=L1', '-c', 'user.email=l1@local', 'commit', '-m', 'seed l1 fixture']);
    const baseOid = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: seedDir, env: cleanEnv, encoding: 'utf8' }).stdout.trim();
    git(seedDir, ['push', `http://${token}@127.0.0.1:${port}/uiowner/webdemo.git`, 'main']);

    // Seed a feature branch + open change with review & inline diff comment so
    // Radar & Train and Change Detail views are exercised under real Chromium.
    git(seedDir, ['checkout', '-b', 'feature-l1']);
    fs.writeFileSync(path.join(seedDir, 'src/main.rs'), 'fn main() {\n    println!("hi l1");\n}\n');
    git(seedDir, ['add', 'src/main.rs']);
    git(seedDir, ['-c', 'user.name=L1', '-c', 'user.email=l1@local', 'commit', '-m', 'update greeting']);
    const headOid = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: seedDir, env: cleanEnv, encoding: 'utf8' }).stdout.trim();
    git(seedDir, ['push', `http://${token}@127.0.0.1:${port}/uiowner/webdemo.git`, 'HEAD:refs/heads/feature-l1']);
    const authJson = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
    const chRes = await fetch(`http://127.0.0.1:${port}/api/v1/repos/uiowner/webdemo/changes`, {
      method: 'POST', headers: authJson,
      body: JSON.stringify({ title: 'Update greeting output', source_ref: 'refs/heads/feature-l1', target_branch: 'main', base_oid: baseOid, head_oid: headOid, state: 'open' }),
    });
    if (!chRes.ok) throw new Error(`create change failed: ${chRes.status}`);
    const chNum = (await chRes.json()).number;
    const revRes = await fetch(`http://127.0.0.1:${port}/api/v1/repos/uiowner/webdemo/changes/${chNum}/reviews`, {
      method: 'POST', headers: authJson,
      body: JSON.stringify({ event: 'approve', body: 'Looks clean and ready to land.', commit_id: headOid }),
    });
    if (!revRes.ok) throw new Error(`create review failed: ${revRes.status}`);
    const cmRes = await fetch(`http://127.0.0.1:${port}/api/v1/repos/uiowner/webdemo/changes/${chNum}/comments`, {
      method: 'POST', headers: authJson,
      body: JSON.stringify({ body: 'Tracking merge readiness in conversation.' }),
    });
    if (!cmRes.ok) throw new Error(`create comment failed: ${cmRes.status}`);
    const inRes = await fetch(`http://127.0.0.1:${port}/api/v1/repos/uiowner/webdemo/changes/${chNum}/comments`, {
      method: 'POST', headers: authJson,
      body: JSON.stringify({ body: 'Inline diff note on greeting.', path: 'src/main.rs', line: 2, commit_id: headOid }),
    });
    if (!inRes.ok) throw new Error(`create inline comment failed: ${inRes.status}`);

    const cdp = await connectCdp(cdpPort);
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable');
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('graft_token', ${JSON.stringify(token)});` });
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${port}/#/` });
    await waitFor(async () => (await cdp.send('Runtime.evaluate', { expression: '!!document.querySelector("#repoList .repo-card")', returnByValue: true })).result.value, 'initial overview');

    const totals = { overflow: 0, consoleErrors: 0, autospaceFails: 0, contrastVeto: 0, contrastAaFail: 0, touchVeto: 0, touchWarn: 0, codeWrapFails: 0 };
    const routes = [
      { name: 'overview', hash: '#/', ready: '!!document.querySelector("#repoList .repo-card")' },
      { name: 'repo', hash: '#/repo/uiowner/webdemo', ready: '!!document.querySelector("#readmeHost .md .prose-poetry")' },
      { name: 'changes', hash: '#/repo/uiowner/webdemo/changes', ready: '!!document.querySelector("#stateFilter .filter-chip") && !!document.querySelector("#riskStrip .risk-strip")' },
      { name: 'radar', hash: '#/repo/uiowner/webdemo/radar', ready: '!!document.querySelector("#radarBody .kv") && !!document.querySelector("#trainBody .kv")' },
      { name: 'change', hash: `#/repo/uiowner/webdemo/change/${chNum}`, ready: '!!document.querySelector("#reviewsCard .review-item") && !!document.querySelector("#diffHost .diff-thread") && !!document.querySelector("#landModeSelect")' },
    ];
    for (const theme of ['dark', 'light']) {
      for (const [w, h] of [[1440, 900], [390, 844]]) {
        await cdp.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: w <= 720 });
        for (const rt of routes) {
          const errBefore = cdp.errors.length;
          await cdp.send('Runtime.evaluate', { expression: `localStorage.setItem('graft_theme','${theme}');document.documentElement.setAttribute('data-theme','${theme}');location.hash=${JSON.stringify(rt.hash)};` });
          await waitFor(async () => (await cdp.send('Runtime.evaluate', { expression: rt.ready, returnByValue: true })).result.value, `${theme} ${w}x${h} ${rt.name}`);
          const r = (await cdp.send('Runtime.evaluate', { expression: `(${AUDIT_FN})(${w <= 720})`, awaitPromise: true, returnByValue: true })).result.value;
          const ce = cdp.errors.length - errBefore;
          totals.overflow += r.overflow > 0 ? 1 : 0; totals.consoleErrors += ce; totals.autospaceFails += r.autospaceFails.length;
          totals.contrastVeto += r.contrastVeto.length; totals.contrastAaFail += r.contrastAaFail.length;
          totals.touchVeto += r.touchVeto.length; totals.touchWarn += r.touchWarn.length; totals.codeWrapFails += r.codeWrapFails.length;
          const veto = r.overflow > 0 || ce > 0 || r.autospaceFails.length || r.contrastVeto.length || r.contrastAaFail.length || r.touchVeto.length || r.codeWrapFails.length;
          console.log(`[${veto ? 'Veto' : r.touchWarn.length ? 'Warn' : 'Pass'}] ${theme} ${w}x${h} ${rt.name} overflow=${r.overflow}px console=${ce} autospace=${r.autospaceFails.length} contrastVeto=${r.contrastVeto.length} contrastAA=${r.contrastAaFail.length} touchVeto=${r.touchVeto.length} touchWarn=${r.touchWarn.length} codeWrap=${r.codeWrapFails.length}`);
          for (const [k, arr] of Object.entries({ autospace: r.autospaceFails, contrastVeto: r.contrastVeto, contrastAA: r.contrastAaFail, touchVeto: r.touchVeto, touchWarn: r.touchWarn, codeWrap: r.codeWrapFails })) {
            if (arr.length) console.log(`  ${k}: ${arr.slice(0, 6).join('; ')}`);
          }
        }
      }
    }
    if (cdp.errors.length) console.log(`  consoleErrors: ${cdp.errors.slice(0, 5).join(' | ')}`);
    cdp.close();
    const failCount = totals.overflow + totals.consoleErrors + totals.autospaceFails + totals.contrastVeto + totals.contrastAaFail + totals.touchVeto + totals.codeWrapFails;
    console.log(`VERDICT: ${failCount > 0 ? 'Veto' : totals.touchWarn > 0 ? 'Warn' : 'Pass'} ${JSON.stringify(totals)}`);
    if (failCount > 0) process.exitCode = 1;
  } finally {
    graftd.kill('SIGKILL'); chrome.kill('SIGKILL'); fs.rmSync(tmp, { recursive: true, force: true });
  }
}
main().catch(e => { console.error(`VERDICT: Veto error=${e.message}`); process.exit(1); });
