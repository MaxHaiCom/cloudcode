#!/usr/bin/env node
'use strict';

/*
 * A deliberately small, offline browser worker.  It creates its own empty
 * profile and speaks only Chrome's private debugging pipe.  It never accepts
 * a URL, a path, a JavaScript expression, a cookie, or a profile from caller.
 * The parent process can expose this line-oriented protocol through its own
 * authenticated transport or MCP adapter.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');


const MAX_HTML = 128 * 1024;
const MAX_TEXT = 4000;
const MAX_ITEMS = 50;
const DEFAULT_VIEWPORT = { width: 1280, height: 800, deviceScaleFactor: 1 };

function browserPath() {
  const candidates = [];
  if (process.platform === 'darwin') {
    candidates.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome');
    candidates.push('/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge');
    candidates.push(path.join(os.homedir(), 'Applications/Google Chrome.app/Contents/MacOS/Google Chrome'));
    candidates.push(path.join(os.homedir(), 'Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge'));
  } else if (process.platform === 'win32') {
    candidates.push(process.env['PROGRAMFILES'] && path.join(process.env['PROGRAMFILES'], 'Google/Chrome/Application/chrome.exe'));
    candidates.push(process.env['PROGRAMFILES'] && path.join(process.env['PROGRAMFILES'], 'Microsoft/Edge/Application/msedge.exe'));
    const programFiles86 = process.env['PROGRAMFILES(X86)'] || process.env['ProgramFiles(x86)'];
    candidates.push(programFiles86 && path.join(programFiles86, 'Google/Chrome/Application/chrome.exe'));
    candidates.push(programFiles86 && path.join(programFiles86, 'Microsoft/Edge/Application/msedge.exe'));
    candidates.push(process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Google/Chrome/Application/chrome.exe'));
  } else {
    candidates.push('/usr/lib/chromium/chromium','/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/microsoft-edge',
      '/snap/bin/chromium', '/opt/google/chrome/google-chrome');
  }
  return candidates.find((p) => typeof p === 'string' && p && fs.existsSync(p));
}

function validViewport(v) {
  if (v === undefined) return { ...DEFAULT_VIEWPORT };
  if (!v || !Number.isInteger(v.width) || !Number.isInteger(v.height) ||
      v.width < 320 || v.width > 3840 || v.height < 240 || v.height > 2160) {
    throw new Error('invalid viewport');
  }
  const scale = v.deviceScaleFactor === undefined ? 1 : v.deviceScaleFactor;
  if (typeof scale !== 'number' || !Number.isFinite(scale) || scale < 1 || scale > 3) {
    throw new Error('invalid viewport scale');
  }
  return { width: v.width, height: v.height, deviceScaleFactor: scale };
}

class Pipe {
  constructor(child) {
    this.child = child;
    this.buffer = Buffer.alloc(0);
    this.pending = new Map();
    // Chrome's private pipe is NUL-delimited on fd 3 (requests) and fd 4
    // (responses); stdin/stdout are deliberately not connected.
    this.input = child.stdio[3];
    this.output = child.stdio[4];
    this.input.on('error', () => this.fail(new Error('input closed')));
    this.output.on('error', () => this.fail(new Error('output closed')));
    this.output.on('data', (data) => this.feed(data));
    child.on('exit', () => this.fail(new Error('browser exited')));
    child.on('error', (error) => this.fail(error));
  }
  feed(data) {
    this.buffer = Buffer.concat([this.buffer, data]);
    while (true) {
      const end = this.buffer.indexOf(0);
      if (end < 0) {
        if (this.buffer.length > 16 * 1024 * 1024) this.fail(new Error('browser message too large'));
        return;
      }
      if (end > 16 * 1024 * 1024) return this.fail(new Error('browser message too large'));
      const body = this.buffer.subarray(0, end);
      this.buffer = this.buffer.subarray(end + 1);
      let message;
      try { message = JSON.parse(body.toString('utf8')); } catch (_) { return this.fail(new Error('invalid browser message')); }
      // Events do not have an id.  Never let one consume a command response.
      if (message.id !== undefined) {
        const waiter = this.pending.get(message.id);
        if (waiter) {
          this.pending.delete(message.id);
          waiter.resolve(message);
        }
      }
    }
  }
  fail(error) {
    for (const waiter of this.pending.values()) waiter.reject(error);
    this.pending.clear();
  }
  call(message) {
    return new Promise((resolve, reject) => {
      if (this.child.exitCode !== null || this.input.destroyed) return reject(new Error("browser closed"));
      const timer = setTimeout(() => { this.pending.delete(message.id); reject(new Error('browser timeout')); }, 7000);
      this.pending.set(message.id, { resolve(v) {clearTimeout(timer);resolve(v);}, reject(e) {clearTimeout(timer);reject(e);} });
      const frame = Buffer.concat([Buffer.from(JSON.stringify(message)), Buffer.from([0])]);
      try { this.input.write(frame); } catch (error) {
        this.pending.delete(message.id);
        reject(error);
      }
    });
  }
  async command(method, params = {}, sessionId) {
    const id = ++this.id;
    const response = await this.call({ id, method, params, ...(sessionId ? { sessionId } : {}) });
    if (response.id !== id) throw new Error('browser response mismatch');
    if (response.error) throw new Error(`browser command rejected (${method}): ${response.error.message || 'unknown error'}`);
    return response.result || {};
  }
  id = 0;
}

// The SSH/MCP process group may be killed without a finally block. A separate
// process waits for EOF and checks the inode before removing only our directory.
async function guardProfile(profile) {
  if (process.platform === 'linux') return; // Primary's private tmpfs dies with the unit.
  const stat = fs.lstatSync(profile, {bigint:true});
  const cleanup = `
    const fs=require('node:fs');
    const [name,dev,ino]=process.argv.slice(1);
    process.stdin.once('end',()=>setTimeout(()=>{
      try {
        const s=fs.lstatSync(name,{bigint:true});
        if (s.isDirectory() && String(s.dev)===dev && String(s.ino)===ino)
          fs.rmSync(name,{recursive:true,force:true,maxRetries:10,retryDelay:150});
      } catch {}
    },4000));
    process.stdin.resume();
    process.stdout.write('R');
  `;
  const g=spawn(process.execPath,['-e',cleanup,profile,String(stat.dev),String(stat.ino)],
                {detached:true,windowsHide:true,stdio:['pipe','pipe','ignore']});
  await new Promise((resolve,reject)=>{
    g.once('error',reject);
    g.once('exit',()=>reject(new Error('cleanup unavailable')));
    g.stdout.once('data',()=>resolve());
  });
  g.unref(); g.stdin.unref(); g.stdout.unref();
  // Keep the write end until the entire worker exits, including forced shutdown.
  globalThis.profileGuard = g;
}

async function launch() {
  const executable = browserPath();
  if (!executable) throw new Error('no supported Chrome or Edge executable found');
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'ocic-web-'));
  try { await guardProfile(profile); } catch (error) { fs.rmdirSync(profile); throw error; }
  const args = [
    '--headless=new', '--remote-debugging-pipe', '--no-first-run', '--no-default-browser-check', '--disable-quic',
    '--disable-sync', '--disable-extensions', '--disable-component-update', '--disable-background-networking',
    '--disable-features=Translate,MediaRouter,OptimizationHints,AutofillServerCommunication',
    '--host-resolver-rules=MAP * ~NOTFOUND', '--proxy-server=http://127.0.0.1:1', '--proxy-bypass-list=<-loopback>',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--user-data-dir=' + profile,
    'about:blank'
  ];
  const child = spawn(executable, args, { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'], windowsHide: true });
  const pipe = new Pipe(child);
  try {
    await pipe.command('Browser.getVersion');
    let page;
    for (let i=0;i<20&&!page;i++) {
      const targets=(await pipe.command('Target.getTargets')).targetInfos || [];
      page=targets.find(t=>t.type==='page');
      if (!page) await new Promise(r=>setTimeout(r,100));
    }
    if (!page) throw new Error('browser page unavailable');
    const attached = await pipe.command('Target.attachToTarget', { targetId: page.targetId, flatten: true });
    const session = attached.sessionId;
    await pipe.command('Page.enable', {}, session);
    await pipe.command('Runtime.enable', {}, session);
    await pipe.command('Network.enable', {}, session);
    await pipe.command('Network.setBlockedURLs', { urls: ['*'] }, session);
    await pipe.command('Browser.setDownloadBehavior', { behavior: 'deny' });
    await pipe.command('Page.setLifecycleEventsEnabled', { enabled: true }, session);
    return new Browser(pipe, child, profile, session, page.targetId);
  } catch (error) {
    await terminate(child, profile);
    throw error;
  }
}

async function terminate(child, profile) {
  if (!child.killed && child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
  await new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) return resolve();
    const timer = setTimeout(() => { child.kill('SIGKILL'); resolve(); }, 2000);
    child.once('exit', () => { clearTimeout(timer); resolve(); });
  });
  fs.rmSync(profile, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
}

class Browser {
  constructor(pipe, child, profile, session, targetId) {
    this.pipe = pipe; this.child = child; this.profile = profile; this.session = session;
    this.targetId = targetId; this.items = [];
  }
  async assertOffline() {
    const infos = (await this.pipe.command('Target.getTargets')).targetInfos || [];
    const pages = infos.filter((target) => target.type === 'page');
    const page = pages.find((target) => target.targetId === this.targetId);
    if (pages.length !== 1 || !page) throw new Error('popup or extra page blocked');
    if (!/^about:blank(?:#.*)?$/.test(page.url || '')) throw new Error('navigation blocked');
  }
  async eval(expression, awaitPromise = false) {
    const result = await this.pipe.command('Runtime.evaluate', { expression, returnByValue: true, awaitPromise, userGesture: false }, this.session);
    if (result.exceptionDetails) throw new Error('page evaluation failed');
    return result.result && result.result.value;
  }
  async render(html, viewport) {
    if (typeof html !== 'string' || html.length > MAX_HTML ||
        /<(?:base|iframe|frame|object|embed|script|meta|link|form)\b/i.test(html) ||
        /\son\w+\s*=/i.test(html) ||
        /(?:javascript:|file:|chrome:|devtools:)/i.test(html) ||
        /(?:src|href|action)\s*=\s*["']?\s*(?:https?:|\/\/|file:|chrome:|devtools:)/i.test(html)) {
      throw new Error('invalid offline HTML');
    }
    this.items = [];
    const v = validViewport(viewport);
    html = `<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'">` + html;
    await this.pipe.command('Emulation.setDeviceMetricsOverride', { ...v, mobile: false }, this.session);
    const frame = (await this.pipe.command('Page.getFrameTree', {}, this.session)).frameTree.frame.id;
    await this.pipe.command('Page.setDocumentContent', { frameId: frame, html }, this.session);
    await this.assertOffline();
    return { width: v.width, height: v.height };
  }
  async snapshot() {
    await this.assertOffline();
    const value = await this.eval(`(() => {
      const text = (document.body && document.body.innerText || '').replace(/\\s+/g,' ').trim().slice(0,${MAX_TEXT});
      const visible = (n) => { const s=getComputedStyle(n), r=n.getBoundingClientRect(); return s.display !== 'none' && s.visibility !== 'hidden' && (r.width > 0 || r.height > 0); };
      const nodes = [...document.querySelectorAll('button,a,input,textarea,select,summary,[role="button"]')].filter(visible).slice(0,${MAX_ITEMS});
      return {title: document.title.slice(0,200), text, width: innerWidth, height: innerHeight, overflow: document.documentElement.scrollWidth > innerWidth, interactive: nodes.map((n,i)=>({index:i,tag:n.tagName.toLowerCase(),label:(n.innerText||n.getAttribute('aria-label')||n.getAttribute('placeholder')||'').trim().slice(0,200)}))};
    })()`);
    this.items = Array.isArray(value && value.interactive) ? value.interactive : [];
    return value;
  }
  async click(index) {
    await this.assertOffline();
    if (!Number.isInteger(index) || index < 0 || index >= this.items.length) throw new Error('invalid interactive index');
    const result = await this.eval(`(() => { const visible=(n)=>{const s=getComputedStyle(n),r=n.getBoundingClientRect();return s.display!=='none'&&s.visibility!=='hidden'&&(r.width>0||r.height>0);}; const n=[...document.querySelectorAll('button,a,input,textarea,select,summary,[role="button"]')].filter(visible)[${index}]; if(!n) throw new Error(); n.click(); return true; })()`);
    await this.assertOffline();
    return { clicked: result === true, index };
  }
  async close() {
    try { await this.pipe.command('Browser.close'); } catch (_) { /* browser may already be gone */ }
    if (this.child.exitCode === null && this.child.signalCode === null) {
      await new Promise(resolve => {
        const timer = setTimeout(resolve, 1200);
        this.child.once('exit', () => {clearTimeout(timer);resolve();});
      });
    }
    await terminate(this.child, this.profile);
  }
}

async function runSelfTest() {
  const browser = await launch();
  try {
    await browser.render('<title>ocic test</title><details><summary>Run</summary><p>opened</p></details>');
    const first = await browser.snapshot();
    if (first.title !== 'ocic test' || first.interactive.length !== 1) throw new Error('snapshot self-test failed');
    await browser.click(0);
    const second = await browser.snapshot();
    if (!second.text.includes('opened') || first.text.includes('opened')) throw new Error('click self-test failed');
    const blocked = await browser.eval(`fetch('https://example.com').then(()=>false).catch(()=>true)`, true);
    if (blocked !== true) throw new Error('network self-test failed');
  } finally { await browser.close(); }
  process.stdout.write('SELF_TEST_OK\n');
}

// One document per worker. No page, cookies, sockets or state survive the request.
// The embedded variant supplies a fixed base64 literal. The isolated Primary
// service reads the same JSON as data on stdin, never executable source.
async function job() {
  if (process.argv[2] === '--self-test') return runSelfTest();
  const bytes = typeof embeddedData === 'string' ? Buffer.from(embeddedData,'base64') : fs.readFileSync(0);
  if (bytes.length > 512*1024) throw new Error('oversize');
  const input = JSON.parse(bytes.toString());
  if (!input || typeof input.html !== 'string' || Object.keys(input).some(k=>!['html','width','height','click'].includes(k)))
    throw new Error('invalid arguments');
  const browser = await launch();
  try {
    await browser.render(input.html, {width:input.width ?? 1280,height:input.height ?? 800});
    const snapshot = await browser.snapshot();
    const response = {platform:process.platform,snapshot};
    if (input.click !== undefined) {
      await browser.click(input.click);
      response.after = await browser.snapshot();
    }
    process.stdout.write(JSON.stringify(response)+'\n');
  } finally { await browser.close(); }
}
job().catch(() => { process.stderr.write('browser job failed\n'); process.exitCode = 2; });
