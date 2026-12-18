// =====================================================================
//  Bio WhatsApp Server (v12.9) — سيرفر واتساب مجاني 24/7 + OTP + Anti-Ban
//  Works on: Hugging Face Spaces (Docker), Render, Koyeb, VPS, or Windows
//  Required Secrets:
//    SUPABASE_URL              = https://wacsvktvjjhrkskfpatp.supabase.co
//    SUPABASE_SERVICE_ROLE_KEY = (Supabase -> Project Settings -> API -> service_role)
// =====================================================================

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pino from 'pino';
import QRCode from 'qrcode';
import makeWASocket, {
  DisconnectReason,
  BufferJSON,
  initAuthCreds,
  fetchLatestBaileysVersion,
  useMultiFileAuthState
} from '@whiskeysockets/baileys';

const PORT = parseInt(process.env.PORT || '7860', 10);
const SB_URL = String(process.env.SUPABASE_URL || 'https://wacsvktvjjhrkskfpatp.supabase.co').trim().replace(/\/+$/, '');
const SB_ANON = String(process.env.SUPABASE_ANON_KEY || 'sb_publishable_6pM_FMo43eQ0s6-cE5d2RA_J8c_GX1J').trim();
const SB_SRV = String(process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
const PLATFORM_NAME = String(process.env.PLATFORM_NAME || 'منصة أ/ عبدالله أبوبكر — الأحياء').trim();
const SITE_URL = String(process.env.SITE_URL || 'https://abdallah-bio.top').trim();
const OTP_SALT = String(process.env.OTP_SALT || SB_SRV || 'bio-wa-otp-v12-9').slice(0, 64);

const logger = pino({ level: process.env.LOG_LEVEL || 'warn' });

/* ---------- CORS & HTTP helpers ---------- */
const ALLOWED_ORIGINS = new Set([
  'https://abdallah-bio.top',
  'https://www.abdallah-bio.top',
  'http://localhost:4190',
  'http://127.0.0.1:4190',
  'http://localhost:3000',
  'http://127.0.0.1:3000'
]);

function corsHeaders(req) {
  const origin = String(req?.headers?.origin || '');
  const allow = !origin || ALLOWED_ORIGINS.has(origin) || /\.(pages\.dev|workers\.dev|hf\.space|onrender\.com|trycloudflare\.com)$/i.test(origin)
    ? (origin || '*')
    : 'https://abdallah-bio.top';
  return {
    'Access-Control-Allow-Origin': allow,
    'Access-Control-Allow-Headers': 'authorization, content-type, x-device-id, apikey',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Max-Age': '86400'
  };
}

function sendJson(req, res, obj, status = 200) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { ...corsHeaders(req), 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
}

function readJsonBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > maxBytes) { reject(new Error('body_too_large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('bad_json'));
      }
    });
    req.on('error', reject);
  });
}

/* ---------- Phone Normalization (Egypt +20 & International) ---------- */
export function normalizePhoneLocal(raw) {
  let d = String(raw || '').replace(/[٠-٩]/g, c => '٠١٢٣٤٥٦٧٨٩'.indexOf(c)).replace(/\D/g, '');
  if (d.startsWith('0020')) d = '0' + d.slice(4);
  else if (d.startsWith('20') && d.length === 12) d = '0' + d.slice(2);
  else if (d.length === 10 && d.startsWith('1')) d = '0' + d;
  return d;
}

export function phoneToWaJid(raw) {
  let d = String(raw || '').replace(/[٠-٩]/g, c => '٠١٢٣٤٥٦٧٨٩'.indexOf(c)).replace(/\D/g, '');
  if (!d) return '';
  if (d.startsWith('00')) d = d.slice(2);
  if (d.startsWith('01') && d.length === 11) d = '20' + d.slice(1);
  else if (d.startsWith('1') && d.length === 10) d = '20' + d;
  if (d.length < 10 || d.length > 15) return '';
  return `${d}@s.whatsapp.net`;
}

export function maskPhone(raw) {
  const d = normalizePhoneLocal(raw);
  if (d.length < 7) return '***';
  return d.slice(0, 4) + '****' + d.slice(-3);
}

export function hashOtp(phone, purpose, code) {
  return crypto.createHash('sha256').update(`${OTP_SALT}::${phone}::${purpose}::${String(code).trim()}`).digest('hex');
}

export function generateOtp6() {
  return String(crypto.randomInt(100000, 999999));
}

/* ---------- Supabase Admin REST Helper ---------- */
function requireServiceKey() {
  if (!SB_SRV) throw new Error('missing_service_role_key');
}

async function sbAdmin(endpoint, { method = 'GET', body, headers = {} } = {}) {
  requireServiceKey();
  const h = {
    apikey: SB_SRV,
    Authorization: 'Bearer ' + SB_SRV,
    Accept: 'application/json',
    ...headers
  };
  const init = { method, headers: h };
  if (body !== undefined) {
    h['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const r = await fetch(SB_URL + endpoint, init);
  const t = await r.text();
  let d = null;
  try { d = t ? JSON.parse(t) : null; } catch { d = t; }
  if (!r.ok) {
    const er = new Error((d && (d.message || d.msg || d.error_description || d.error)) || `sb_http_${r.status}`);
    er.status = r.status;
    throw er;
  }
  return d;
}

async function verifyCallerJwt(req) {
  const auth = String(req.headers.authorization || '');
  const token = auth.replace(/^Bearer\s+/i, '').trim();
  if (!token) return null;
  const pubKey = SB_SRV || SB_ANON;
  const r = await fetch(`${SB_URL}/auth/v1/user`, {
    headers: { apikey: pubKey, Authorization: 'Bearer ' + token }
  });
  if (!r.ok) return null;
  const u = await r.json().catch(() => null);
  if (!u?.id) return null;
  if (SB_SRV) {
    const rows = await sbAdmin(`/rest/v1/profiles?id=eq.${encodeURIComponent(u.id)}&select=id,role,status,full_name,phone,parent_phone,grade`);
    return Array.isArray(rows) && rows[0] ? rows[0] : null;
  }
  const pr = await fetch(`${SB_URL}/rest/v1/profiles?id=eq.${encodeURIComponent(u.id)}&select=id,role,status,full_name,phone,parent_phone,grade`, {
    headers: { apikey: SB_ANON, Authorization: 'Bearer ' + token }
  });
  const rows = await pr.json().catch(() => []);
  return Array.isArray(rows) && rows[0] ? rows[0] : null;
}

/* ---------- Persistent Supabase Auth State for Baileys (Paginated & Crash-Safe v13.7) ---------- */
async function useSupabaseAuthState() {
  if (!SB_SRV) {
    const dir = path.join(process.cwd(), 'wa-session');
    fs.mkdirSync(dir, { recursive: true });
    return useMultiFileAuthState(dir);
  }

  const mem = new Map();

  // 1) Load `creds` EXPLICITLY by primary key first (never lost past Supabase's 1000-row cap!).
  //    If Supabase has a transient network hiccup, THROW so startWhatsApp retries in 6s
  //    instead of silently resetting to initAuthCreds() and wiping the logged-in session!
  const credsRows = await sbAdmin('/rest/v1/wa_auth?key=eq.creds&select=key,value');
  if (Array.isArray(credsRows) && credsRows[0]?.value) {
    mem.set('creds', JSON.parse(JSON.stringify(credsRows[0].value), BufferJSON.reviver));
  }

  // 2) Paginate ALL remaining wa_auth keys (0-999, 1000-1999, ...) so session/pre-key rows never truncate
  const PAGE = 1000;
  for (let offset = 0; offset < 20000; offset += PAGE) {
    const rows = await sbAdmin(`/rest/v1/wa_auth?key=neq.creds&select=key,value&order=key.asc`, {
      headers: { Range: `${offset}-${offset + PAGE - 1}` }
    });
    if (!Array.isArray(rows) || !rows.length) break;
    for (const row of rows) {
      try {
        mem.set(row.key, JSON.parse(JSON.stringify(row.value), BufferJSON.reviver));
      } catch { }
    }
    if (rows.length < PAGE) break;
  }

  const creds = mem.get('creds') || initAuthCreds();
  const hadSavedCreds = mem.has('creds');
  console.log(`WA_AUTH_LOADED rows=${mem.size} hadSavedCreds=${hadSavedCreds}`);

  const persistRow = async (key, val) => {
    try {
      const serialized = JSON.parse(JSON.stringify(val, BufferJSON.replacer));
      await sbAdmin('/rest/v1/wa_auth?on_conflict=key', {
        method: 'POST',
        headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
        body: { key, value: serialized, updated_at: new Date().toISOString() }
      });
    } catch (e) {
      logger.warn({ key, err: e.message }, 'wa_auth upsert failed');
    }
  };

  const deleteRow = async (key) => {
    try {
      await sbAdmin(`/rest/v1/wa_auth?key=eq.${encodeURIComponent(key)}`, { method: 'DELETE' });
    } catch (e) {
      logger.warn({ key, err: e.message }, 'wa_auth delete failed');
    }
  };

  return {
    hadSavedCreds,
    state: {
      creds,
      keys: {
        get: async (type, ids) => {
          const data = {};
          for (const id of ids) {
            const k = `${type}-${id}`;
            if (mem.has(k)) data[id] = mem.get(k);
          }
          return data;
        },
        set: async (data) => {
          const ops = [];
          for (const category of Object.keys(data)) {
            for (const id of Object.keys(data[category])) {
              const val = data[category][id];
              const k = `${category}-${id}`;
              if (val) {
                mem.set(k, val);
                ops.push(persistRow(k, val));
              } else {
                mem.delete(k);
                ops.push(deleteRow(k));
              }
            }
          }
          if (ops.length) await Promise.allSettled(ops);
        }
      }
    },
    saveCreds: async () => {
      mem.set('creds', creds);
      await persistRow('creds', creds);
    },
    clearAll: async () => {
      mem.clear();
      try {
        await sbAdmin('/rest/v1/wa_auth?key=neq.__none__', { method: 'DELETE' });
      } catch { }
    }
  };
}

/* ---------- WhatsApp Connection Manager + Anti-Ban Queue ---------- */
const WA = {
  sock: null,
  auth: null,
  gen: 0,
  connected: false,
  connecting: false,
  phone: '',
  qrRaw: '',
  qrDataUrl: '',
  lastErr: '',
  sentToday: 0,
  sentDay: new Date().toISOString().slice(0, 10),
  queue: [],
  draining: false,
  batchCount: 0,
  clearAuth: null,
  connectStartedAt: 0,
  lastOpenAt: 0,
  reconnects: 0,
  bootAt: Date.now()
};

const sleep = ms => new Promise(r => setTimeout(r, ms));
const randBetween = (min, max) => Math.floor(min + Math.random() * (max - min + 1));

function bumpSentToday() {
  const today = new Date().toISOString().slice(0, 10);
  if (WA.sentDay !== today) { WA.sentDay = today; WA.sentToday = 0; }
  WA.sentToday++;
}

let _reconnectTimer = null;
function scheduleReconnect(delayMs = 4500) {
  if (_reconnectTimer) clearTimeout(_reconnectTimer);
  _reconnectTimer = setTimeout(() => {
    _reconnectTimer = null;
    startWhatsApp();
  }, delayMs);
}

async function startWhatsApp(forceFreshAuth = false) {
  if (WA.connected && !forceFreshAuth) return;
  if (WA.connecting && !forceFreshAuth) {
    // Do NOT kill an active QR wait or handshake unless genuinely stalled > 90s without QR
    if (WA.qrRaw || Date.now() - (WA.connectStartedAt || 0) < 90000) return;
  }
  const myGen = ++WA.gen;
  if (WA.sock) {
    try { WA.sock.ev?.removeAllListeners?.(); } catch { }
    try { WA.sock.end?.(); } catch { }
    WA.sock = null;
  }
  WA.connecting = true;
  WA.connectStartedAt = Date.now();
  try {
    // Reuse in-memory auth state across reconnects so a Supabase hiccup can NEVER wipe the session!
    if (!WA.auth || forceFreshAuth) {
      WA.auth = await useSupabaseAuthState();
    }
    const auth = WA.auth;
    WA.clearAuth = async () => {
      WA.auth = null;
      if (auth.clearAll) {
        await auth.clearAll();
      } else {
        const dir = path.join(process.cwd(), 'wa-session');
        if (fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
      }
    };

    let version;
    try {
      const v = await fetchLatestBaileysVersion();
      version = v.version;
    } catch { }

    if (myGen !== WA.gen) return;

    const sock = makeWASocket({
      ...(version ? { version } : {}),
      auth: auth.state,
      logger,
      printQRInTerminal: false,
      browser: ['BioPlatform', 'Chrome', '13.7'],
      markOnlineOnConnect: false,
      syncFullHistory: false,
      connectTimeoutMs: 45000,
      keepAliveIntervalMs: 25000,
      retryRequestDelayMs: 1500
    });
    WA.sock = sock;

    sock.ev.on('creds.update', auth.saveCreds);
    sock.ev.on('connection.update', async (upd) => {
      if (myGen !== WA.gen) return; // Ignore stale events from replaced sockets!
      const { connection, lastDisconnect, qr } = upd;
      if (qr) {
        WA.qrRaw = qr;
        WA.connected = false;
        WA.connecting = false;
        try {
          WA.qrDataUrl = await QRCode.toDataURL(qr, { width: 320, margin: 2 });
        } catch { WA.qrDataUrl = ''; }
      }
      if (connection === 'open') {
        WA.connected = true;
        WA.connecting = false;
        WA.lastOpenAt = Date.now();
        WA.qrRaw = '';
        WA.qrDataUrl = '';
        WA.lastErr = '';
        const meId = sock.user?.id || '';
        WA.phone = meId.split(':')[0].split('@')[0];
        console.log(`WA_CONNECTED=+${WA.phone}`);
        drainQueue();
      } else if (connection === 'close') {
        WA.connected = false;
        WA.connecting = false;
        const code = lastDisconnect?.error?.output?.statusCode;
        WA.lastErr = `disconnected_${code || 'unknown'}`;
        WA.reconnects++;
        console.log(`WA_CLOSED code=${code || 'unknown'} reconnects=${WA.reconnects}`);
        if (code === DisconnectReason.loggedOut) {
          // Only clear stored creds on explicit loggedOut (401)
          WA.phone = '';
          WA.qrRaw = '';
          WA.qrDataUrl = '';
          if (WA.clearAuth) await WA.clearAuth();
          scheduleReconnect(3000);
        } else if (code === 440) {
          // Conflict (another instance or rapid reconnect) — wait slightly longer before single clean reconnect
          scheduleReconnect(10000);
        } else {
          scheduleReconnect(4000);
        }
      }
    });
  } catch (e) {
    if (myGen !== WA.gen) return;
    WA.connecting = false;
    WA.lastErr = String(e?.message || e);
    logger.error({ err: WA.lastErr }, 'startWhatsApp error');
    scheduleReconnect(8000);
  }
}

function enqueueMessage({ jid, text, priority = 1 }) {
  return new Promise((resolve, reject) => {
    const job = { jid, text, priority, resolve, reject, createdAt: Date.now() };
    if (priority === 0) {
      // Priority 0 = OTP: jump ahead of broadcasts!
      const idx = WA.queue.findIndex(x => x.priority > 0);
      if (idx === -1) WA.queue.push(job);
      else WA.queue.splice(idx, 0, job);
    } else {
      WA.queue.push(job);
    }
    drainQueue();
  });
}

async function drainQueue() {
  if (WA.draining || !WA.connected || !WA.sock) return;
  WA.draining = true;
  try {
    while (WA.queue.length && WA.connected && WA.sock) {
      const job = WA.queue.shift();
      try {
        if (job.priority > 0) {
          try { await WA.sock.sendPresenceUpdate('composing', job.jid); } catch { }
          await sleep(randBetween(700, 1400));
        }
        await WA.sock.sendMessage(job.jid, { text: job.text });
        bumpSentToday();
        job.resolve(true);

        if (job.priority === 0) {
          await sleep(randBetween(600, 1200));
        } else {
          WA.batchCount++;
          if (WA.batchCount % 25 === 0) {
            await sleep(randBetween(14000, 20000));
          } else {
            await sleep(randBetween(4500, 8500));
          }
        }
      } catch (e) {
        job.reject(e);
        await sleep(2000);
      }
    }
  } finally {
    WA.draining = false;
  }
}

/* ---------- OTP Rate Limiter & Business Logic ---------- */
const otpRateMem = new Map();
function checkRateLimit(key, maxHits = 3, windowMs = 10 * 60 * 1000) {
  const now = Date.now();
  const arr = (otpRateMem.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= maxHits) return false;
  arr.push(now);
  otpRateMem.set(key, arr);
  return true;
}

async function findProfileByPhone(phone) {
  const local = normalizePhoneLocal(phone);
  const rows = await sbAdmin(`/rest/v1/profiles?phone=eq.${encodeURIComponent(local)}&select=id,role,status,full_name,phone,parent_phone,grade`);
  return Array.isArray(rows) && rows[0] ? rows[0] : null;
}

async function createAndSendOtp({ phone, targetPhone, purpose, studentName }) {
  if (!WA.connected) throw new Error('wa_offline');
  const local = normalizePhoneLocal(phone);
  if (!/^01[0125]\d{8}$/.test(local)) throw new Error('invalid_phone');
  if (!checkRateLimit(`${purpose}:${local}`, 3, 10 * 60 * 1000)) throw new Error('otp_rate_limited');

  const sendTo = phoneToWaJid(targetPhone || local);
  if (!sendTo) throw new Error('invalid_phone');

  const code = generateOtp6();
  const codeHash = hashOtp(local, purpose, code);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

  await sbAdmin('/rest/v1/otp_codes', {
    method: 'POST',
    headers: { Prefer: 'return=minimal' },
    body: { phone: local, purpose, code_hash: codeHash, expires_at: expiresAt }
  });

  const label = purpose === 'signup'
    ? 'تأكيد تسجيل حسابك الجديد'
    : purpose === 'reset'
      ? 'إعادة تعيين كلمة السر'
      : 'تأكيد الدخول من جهاز جديد';

  const msg = `🔐 *${PLATFORM_NAME}*\n\n${studentName ? `أهلاً ${studentName}، ` : ''}كود ${label} هو:\n\n*${code}*\n\n⏱️ صالح لمدة 10 دقائق فقط — لا تشاركه مع أي شخص.\n${SITE_URL}`;
  await enqueueMessage({ jid: sendTo, text: msg, priority: 0 });
  return { masked: maskPhone(targetPhone || local) };
}

async function verifyStoredOtp(phone, purpose, code) {
  const local = normalizePhoneLocal(phone);
  const cleanCode = String(code || '').replace(/[٠-٩]/g, c => '٠١٢٣٤٥٦٧٨٩'.indexOf(c)).replace(/\D/g, '');
  if (cleanCode.length !== 6) throw new Error('invalid_otp_format');

  const rows = await sbAdmin(
    `/rest/v1/otp_codes?phone=eq.${encodeURIComponent(local)}&purpose=eq.${encodeURIComponent(purpose)}&used_at=is.null&order=created_at.desc&limit=1`
  );
  const rec = Array.isArray(rows) && rows[0] ? rows[0] : null;
  if (!rec) throw new Error('otp_not_found');
  if (new Date(rec.expires_at).getTime() < Date.now()) throw new Error('otp_expired');
  if (rec.attempts >= 5) throw new Error('otp_too_many_tries');

  const expected = hashOtp(local, purpose, cleanCode);
  if (expected !== rec.code_hash) {
    await sbAdmin(`/rest/v1/otp_codes?id=eq.${encodeURIComponent(rec.id)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=minimal' },
      body: { attempts: rec.attempts + 1 }
    });
    throw new Error('otp_wrong');
  }

  await sbAdmin(`/rest/v1/otp_codes?id=eq.${encodeURIComponent(rec.id)}`, {
    method: 'PATCH',
    headers: { Prefer: 'return=minimal' },
    body: { used_at: new Date().toISOString() }
  });
  return true;
}

/* ---------- HTTP Server Routes ---------- */
export async function handleRequest(req, res) {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders(req));
    res.end();
    return;
  }

  const u = new URL(req.url || '/', `http://localhost:${PORT}`);
  const p = u.pathname;

  // Public Health Check (supports BOTH GET and HEAD for UptimeRobot / Cron-job.org / Supabase pg_cron!)
  if ((req.method === 'GET' || req.method === 'HEAD') && (p === '/health' || p === '/ping')) {
    if (!WA.connected && !WA.qrRaw && (!WA.connecting || Date.now() - (WA.connectStartedAt || 0) > 90000)) {
      startWhatsApp();
    }
    const headers = {
      ...corsHeaders(req),
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
      Pragma: 'no-cache',
      Expires: '0'
    };
    if (req.method === 'HEAD') {
      res.writeHead(200, headers);
      res.end();
      return;
    }
    res.writeHead(200, headers);
    res.end(JSON.stringify({
      ok: true,
      v: '13.7',
      connected: WA.connected,
      connecting: WA.connecting,
      hasQr: !!WA.qrRaw,
      phone: WA.phone ? maskPhone(WA.phone) : '',
      queue: WA.queue.length,
      sentToday: WA.sentToday,
      reconnects: WA.reconnects,
      uptimeMin: Math.round((Date.now() - WA.bootAt) / 60000),
      lastErr: WA.lastErr,
      sbConfigured: !!SB_SRV,
      ts: Date.now()
    }));
    return;
  }

  // Friendly Status Landing Page (also accepts HEAD)
  if ((req.method === 'GET' || req.method === 'HEAD') && p === '/') {
    if (!WA.connected && !WA.qrRaw && (!WA.connecting || Date.now() - (WA.connectStartedAt || 0) > 90000)) {
      startWhatsApp();
    }
    if (req.method === 'HEAD') {
      res.writeHead(200, { ...corsHeaders(req), 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end();
      return;
    }
    const html = `<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Bio WhatsApp Server</title>
    <style>body{font-family:system-ui,Tahoma,sans-serif;background:#f8fafc;color:#0f172a;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
    .card{background:#fff;border:1px solid #e2e8f0;border-radius:20px;padding:24px;max-width:440px;width:100%;text-align:center;box-shadow:0 12px 32px rgba(15,23,42,.08)}
    .dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:${WA.connected ? '#16a34a' : '#d97706'};margin-inline-end:6px}
    h1{margin:0 0 8px;color:#b40024;font-size:21px}p{color:#475569;font-size:14px;line-height:1.7}code{background:#f1f5f9;padding:2px 7px;border-radius:6px}</style></head>
    <body><div class="card"><h1>🧬 سيرفر واتساب المنصة (v12.9)</h1>
    <p><span class="dot"></span><b>${WA.connected ? `متصل بواتساب (${maskPhone(WA.phone)})` : 'في انتظار ربط QR من لوحة تحكم المنصة'}</b></p>
    <p>الطابور الحالي: <b>${WA.queue.length}</b> رسالة · المرسل اليوم: <b>${WA.sentToday}</b></p>
    <p>لربط رقم الواتساب أو إرسال الرسائل، افتح <b>🎛️ تحكم المنصة</b> في <a href="${SITE_URL}">${SITE_URL}</a> والصق رابط السيرفر ده.</p></div></body></html>`;
    res.writeHead(200, { ...corsHeaders(req), 'Content-Type': 'text/html; charset=utf-8' });
    res.end(html);
    return;
  }

  if (req.method !== 'POST') return sendJson(req, res, { error: 'method_not_allowed' }, 405);

  let body = {};
  try { body = await readJsonBody(req); }
  catch (e) { return sendJson(req, res, { error: e.message }, 400); }

  try {
    /* ---- Teacher-Only WhatsApp Control & Broadcast Routes ---- */
    if (p.startsWith('/api/wa/')) {
      const caller = await verifyCallerJwt(req);
      if (!caller) return sendJson(req, res, { error: 'not_signed_in' }, 401);
      if (caller.role !== 'teacher') return sendJson(req, res, { error: 'teacher_only' }, 403);

      if (p === '/api/wa/status') {
        if (!WA.sock && !WA.connecting) startWhatsApp();
        return sendJson(req, res, {
          ok: true,
          connected: WA.connected,
          phone: WA.phone,
          qrDataUrl: WA.connected ? '' : WA.qrDataUrl,
          queue: WA.queue.length,
          sentToday: WA.sentToday,
          lastErr: WA.lastErr,
          sbConfigured: !!SB_SRV
        });
      }

      if (p === '/api/wa/reconnect') {
        WA.connected = false; WA.connecting = false; WA.qrRaw = ''; WA.qrDataUrl = '';
        scheduleReconnect(250);
        return sendJson(req, res, { ok: true });
      }

      if (p === '/api/wa/pair') {
        const rawPh = normalizePhoneLocal(body.phone);
        const intl = rawPh.startsWith('01') && rawPh.length === 11 ? '20' + rawPh.slice(1) : rawPh;
        if (!intl || intl.length < 10) return sendJson(req, res, { ok: false, error: 'invalid_phone' }, 400);
        if (!WA.sock) await startWhatsApp();
        if (!WA.sock?.requestPairingCode) return sendJson(req, res, { ok: false, error: 'pairing_not_supported' }, 400);
        const code = await WA.sock.requestPairingCode(intl);
        return sendJson(req, res, { ok: true, pairingCode: code });
      }

      if (p === '/api/wa/logout') {
        try { await WA.sock?.logout?.(); } catch { }
        WA.connected = false; WA.connecting = false; WA.phone = ''; WA.qrRaw = ''; WA.qrDataUrl = '';
        if (WA.clearAuth) await WA.clearAuth();
        WA.auth = null;
        setTimeout(() => startWhatsApp(true), 1200);
        return sendJson(req, res, { ok: true });
      }

      if (p === '/api/wa/send') {
        if (!WA.connected) return sendJson(req, res, { ok: false, error: 'wa_offline' }, 503);
        const text = String(body.text || '').trim();
        if (!text || text.length > 2000) return sendJson(req, res, { ok: false, error: 'bad_text' }, 400);

        const targets = new Map();
        if (body.phone) {
          const jid = phoneToWaJid(body.phone);
          if (jid) targets.set(jid, body.name || '');
        } else if (body.student_id) {
          const rows = await sbAdmin(`/rest/v1/profiles?id=eq.${encodeURIComponent(body.student_id)}&select=full_name,phone,parent_phone`);
          const st = Array.isArray(rows) && rows[0];
          if (st) {
            const ph = body.to_parent && st.parent_phone ? st.parent_phone : st.phone;
            const jid = phoneToWaJid(ph);
            if (jid) targets.set(jid, st.full_name || '');
          }
        } else {
          // Broadcast to grade or all active students
          const grade = String(body.grade || 'all');
          let q = '/rest/v1/profiles?role=eq.student&status=eq.active&select=full_name,phone,parent_phone,grade';
          if (grade && grade !== 'all') q += `&grade=eq.${encodeURIComponent(grade)}`;
          const rows = await sbAdmin(q);
          for (const st of (Array.isArray(rows) ? rows : [])) {
            const ph = body.to_parent && st.parent_phone ? st.parent_phone : st.phone;
            const jid = phoneToWaJid(ph);
            if (jid) targets.set(jid, st.full_name || '');
          }
        }

        const list = [...targets.entries()].slice(0, 350);
        if (!list.length) return sendJson(req, res, { ok: true, queued: 0 });

        // Queue asynchronously (returns immediately so teacher UI stays instant!)
        for (const [jid, nm] of list) {
          const personalized = text.replace(/\{name\}/g, nm ? nm.split(/\s+/)[0] : 'بطل');
          enqueueMessage({ jid, text: personalized, priority: list.length === 1 ? 0 : 1 }).catch(e => {
            logger.warn({ jid, err: e.message }, 'wa send failed');
          });
        }
        return sendJson(req, res, { ok: true, queued: list.length, estSeconds: list.length === 1 ? 2 : list.length * 6 });
      }
    }

    /* ---- OTP Routes (Signup / Forgot Password / New Device) ---- */
    if (p === '/api/otp/send') {
      const purpose = String(body.purpose || '').trim();
      if (!['signup', 'reset', 'device'].includes(purpose)) return sendJson(req, res, { ok: false, error: 'bad_purpose' }, 400);

      if (purpose === 'device') {
        const caller = await verifyCallerJwt(req);
        if (!caller) return sendJson(req, res, { ok: false, error: 'not_signed_in' }, 401);
        const sendTarget = body.to_parent && caller.parent_phone ? caller.parent_phone : caller.phone;
        const r = await createAndSendOtp({ phone: caller.phone, targetPhone: sendTarget, purpose: 'device', studentName: caller.full_name });
        return sendJson(req, res, { ok: true, masked: r.masked });
      }

      const local = normalizePhoneLocal(body.phone);
      if (!/^01[0125]\d{8}$/.test(local)) return sendJson(req, res, { ok: false, error: 'invalid_phone' }, 400);

      const existing = await findProfileByPhone(local);
      if (purpose === 'signup') {
        if (existing) return sendJson(req, res, { ok: false, error: 'phone_already_used' }, 409);
        const r = await createAndSendOtp({ phone: local, purpose: 'signup' });
        return sendJson(req, res, { ok: true, masked: r.masked });
      }

      if (purpose === 'reset') {
        if (!existing) return sendJson(req, res, { ok: false, error: 'phone_not_found' }, 404);
        if (existing.role === 'teacher') return sendJson(req, res, { ok: false, error: 'teacher_reset_blocked' }, 403);
        const r = await createAndSendOtp({ phone: local, purpose: 'reset', studentName: existing.full_name });
        return sendJson(req, res, { ok: true, masked: r.masked });
      }
    }

    if (p === '/api/otp/verify') {
      const purpose = String(body.purpose || '').trim();
      if (!['signup', 'reset', 'device'].includes(purpose)) return sendJson(req, res, { ok: false, error: 'bad_purpose' }, 400);

      if (purpose === 'device') {
        const caller = await verifyCallerJwt(req);
        if (!caller) return sendJson(req, res, { ok: false, error: 'not_signed_in' }, 401);
        const deviceId = String(body.device_id || req.headers['x-device-id'] || '').trim();
        if (!deviceId) return sendJson(req, res, { ok: false, error: 'missing_device_id' }, 400);
        await verifyStoredOtp(caller.phone, 'device', body.code);
        await sbAdmin(`/rest/v1/devices?student_id=eq.${encodeURIComponent(caller.id)}&device_id=eq.${encodeURIComponent(deviceId)}`, {
          method: 'PATCH',
          headers: { Prefer: 'return=minimal' },
          body: { approved: true, last_at: new Date().toISOString() }
        });
        return sendJson(req, res, { ok: true, approved: true });
      }

      const local = normalizePhoneLocal(body.phone);
      if (!/^01[0125]\d{8}$/.test(local)) return sendJson(req, res, { ok: false, error: 'invalid_phone' }, 400);

      if (purpose === 'signup') {
        await verifyStoredOtp(local, 'signup', body.code);
        return sendJson(req, res, { ok: true, verified: true });
      }

      if (purpose === 'reset') {
        const newPw = String(body.new_password || '');
        if (newPw.length < 6) return sendJson(req, res, { ok: false, error: 'weak_password' }, 400);
        const stu = await findProfileByPhone(local);
        if (!stu || stu.role === 'teacher') return sendJson(req, res, { ok: false, error: 'phone_not_found' }, 404);
        await verifyStoredOtp(local, 'reset', body.code);
        await sbAdmin(`/auth/v1/admin/users/${encodeURIComponent(stu.id)}`, {
          method: 'PUT',
          body: { password: newPw }
        });
        return sendJson(req, res, { ok: true, reset: true });
      }
    }

    return sendJson(req, res, { error: 'not_found' }, 404);
  } catch (e) {
    const code = String(e?.message || e);
    const status = code === 'wa_offline' ? 503
      : code === 'otp_rate_limited' ? 429
      : /invalid_|otp_wrong|otp_expired|otp_not_found|otp_too_many|weak_password/.test(code) ? 400
      : 500;
    return sendJson(req, res, { ok: false, error: code }, status);
  }
}

if (process.env.WA_TEST_MODE !== '1') {
  const srv = http.createServer((req, res) => {
    handleRequest(req, res).catch(e => {
      logger.error({ err: e.message }, 'unhandled request error');
      if (!res.headersSent) sendJson(req, res, { ok: false, error: 'internal_error' }, 500);
    });
  });
  srv.listen(PORT, '0.0.0.0', () => {
    console.log(`BIO_WA_SERVER_LISTENING=:${PORT} sbAdmin=${!!SB_SRV}`);
    startWhatsApp();
    // Watchdog: every 2 minutes ensure Baileys socket didn't silently stall (never interrupt an active QR or connected socket!)
    setInterval(() => {
      if (!WA.connected && !WA.qrRaw && (!WA.connecting || Date.now() - (WA.connectStartedAt || 0) > 90000)) {
        startWhatsApp();
      }
    }, 120000).unref();
  });
}
