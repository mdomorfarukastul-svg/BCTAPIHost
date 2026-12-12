// Shared helpers. Files starting with "_" inside /api are not deployed as endpoints.
// Needs two environment variables in Vercel: SUPABASE_URL and SUPABASE_SECRET_KEY.
const crypto = require('crypto');

const BASE = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const KEY = process.env.SUPABASE_SECRET_KEY || '';
const COOKIE = 'bct_session';
const SESSION_HOURS = 12;

const ready = () => !!(BASE && KEY);

async function sb(path, { method = 'GET', body, prefer } = {}) {
  const headers = { apikey: KEY, 'Content-Type': 'application/json' };
  if (prefer) headers.Prefer = prefer;
  const r = await fetch(`${BASE}/rest/v1/${path}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body)
  });
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (e) {}
  return { ok: r.ok, status: r.status, data };
}

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const ip = req => (String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '');

function cookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
const cookieStr = (value, maxAge) =>
  `${COOKIE}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;

function json(res, status, obj) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}

function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch (e) { return false; }
}

async function getAdmin(req) {
  const token = cookies(req)[COOKIE];
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const now = encodeURIComponent(new Date().toISOString());
  const r = await sb(`admin_sessions?token_hash=eq.${sha(token)}&expires_at=gt.${now}&select=id,admin_id,admin_accounts(admin_name,is_active)&limit=1`);
  const row = r.ok && r.data && r.data[0];
  if (!row || !row.admin_accounts || !row.admin_accounts.is_active) return null;
  return { id: row.admin_id, name: row.admin_accounts.admin_name, sessionId: row.id };
}

// Checks method, origin, configuration and session. Sends the error itself and returns null on failure.
async function guard(req, res, methods) {
  if (!methods.includes(req.method)) { json(res, 405, { error: 'Method not allowed' }); return null; }
  if (req.method !== 'GET' && !sameOrigin(req)) { json(res, 403, { error: 'Blocked' }); return null; }
  if (!ready()) { json(res, 500, { error: 'Server is not configured' }); return null; }
  const admin = await getAdmin(req);
  if (!admin) { json(res, 401, { error: 'Not signed in' }); return null; }
  return admin;
}

module.exports = { sb, sha, ip, json, guard, ready, cookieStr, cookies, COOKIE, SESSION_HOURS, crypto };
