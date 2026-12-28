const bcrypt = require('bcryptjs');
const { sb, sha, ip, json, ready, cookies, cookieStr, SESSION_HOURS, crypto } = require('./_lib');

// Only used so a wrong email costs the same time as a wrong password.
const DUMMY = '$2y$12$EWzWztjE3YL6Uc3PsEL9HeSj15DNfkhPz5tcx05W5ttq/lDb1D07O';
const MAX_FAILS = 8;          // failed attempts per IP ...
const WINDOW_MIN = 15;        // ... within this many minutes

// reCAPTCHA pass: a signed cookie that lasts 10 minutes. Both login methods require it.
const sign = v => crypto.createHmac('sha256', process.env.SUPABASE_SECRET_KEY).update('human:' + v).digest('hex');
const humanCookie = (v, age) => `bct_human=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;
const isHuman = req => {
  const [exp, mac] = String(cookies(req).bct_human || '').split('.');
  return Number(exp) > Date.now() && mac === sign(exp);
};
const fingerprint = b => String(b.fp || '').replace(/[^a-f0-9]/g, '').slice(0, 64) || null;

async function captchaCheck(req, res) {
  let sameSite = false;
  try { sameSite = new URL(req.headers.origin).host === req.headers.host; } catch (e) {}
  if (!sameSite) return json(res, 403, { error: 'Blocked' });
  if (!process.env.RECAPTCHA_SECRET_KEY) return json(res, 500, { error: 'RECAPTCHA_SECRET_KEY is missing' });
  const r = await fetch('https://www.google.com/recaptcha/api/siteverify', { method: 'POST',
    body: new URLSearchParams({ secret: process.env.RECAPTCHA_SECRET_KEY, response: String(req.body.captcha), remoteip: ip(req) }) });
  const d = await r.json();
  if (!d.success || d.hostname !== String(req.headers.host).split(':')[0]) return json(res, 403, { error: 'reCAPTCHA failed' });
  const exp = String(Date.now() + 600000);
  res.setHeader('Set-Cookie', humanCookie(exp + '.' + sign(exp), 600));
  json(res, 200, { ok: true });
}

const go = (res, loc) => {
  res.statusCode = 303;
  res.setHeader('Location', loc);
  res.setHeader('Cache-Control', 'no-store');
  res.end();
};
const tail = s => String(s || '').replace(/\D/g, '').slice(-10);

// Google sign-in: verifies the Supabase token, admits only emails already in admin_accounts.
async function googleLogin(req, res) {
  let sameSite = false;
  try { sameSite = new URL(req.headers.origin).host === req.headers.host; } catch (e) {}
  if (!sameSite) return json(res, 403, { error: 'Blocked' });
  const token = String((req.body || {}).access_token || '');
  if (!token) return json(res, 400, { error: 'No token' });

  const r = await fetch(`${process.env.SUPABASE_URL.replace(/\/+$/, '')}/auth/v1/user`, {
    headers: { apikey: process.env.SUPABASE_SECRET_KEY, Authorization: `Bearer ${token}` }
  });
  if (!r.ok) return json(res, 401, { error: 'Google sign-in failed' });
  const user = await r.json();

  // The token was verified above; now make sure this session really came from OAuth (Google).
  let claims = {};
  try { claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()); } catch (e) {}
  const viaOAuth = (claims.amr || []).some(a => a.method === 'oauth');
  const email = String(user.email || '').toLowerCase();
  const google = (user.identities || []).some(i => i.provider === 'google' &&
    String((i.identity_data || {}).email || '').toLowerCase() === email &&
    (i.identity_data || {}).email_verified === true);
  if (!email || !viaOAuth || !google) return json(res, 403, { error: 'This account is not allowed' });

  const a = await sb(`admin_accounts?email=eq.${encodeURIComponent(email)}&select=id,is_active&limit=1`);
  if (!a.ok) return json(res, 500, { error: 'Server error' });
  const row = a.data[0];
  const ok = !!row && row.is_active;
  const addr = ip(req);
  await sb('admin_login_history', { method: 'POST', prefer: 'return=minimal', body: {
    admin_id: row ? row.id : null, email_tried: email, ip_address: addr,
    user_agent: String(req.headers['user-agent'] || '').slice(0, 300), success: ok, device_fingerprint: fingerprint(req.body) } });
  if (!ok) return json(res, 403, { error: 'This account is not an admin' });

  const session = crypto.randomBytes(32).toString('hex');
  const s = await sb('admin_sessions', { method: 'POST', prefer: 'return=minimal', body: {
    admin_id: row.id, token_hash: sha(session), ip_address: addr,
    expires_at: new Date(Date.now() + SESSION_HOURS * 3600000).toISOString() } });
  if (!s.ok) return json(res, 500, { error: 'Server error' });
  res.setHeader('Set-Cookie', cookieStr(session, SESSION_HOURS * 3600));
  json(res, 200, { ok: true });
}

module.exports = async (req, res) => {
  // Public values only (the publishable key is safe in a browser)
  if (req.method === 'GET' && (req.query || {}).config) {
    return json(res, 200, { url: (process.env.SUPABASE_URL || '').replace(/\/+$/, ''), key: process.env.SUPABASE_PUBLISHABLE_KEY || '', sitekey: process.env.RECAPTCHA_SITE_KEY || '' });
  }
  if (req.method !== 'POST') return go(res, '/login');
  if (!ready()) return go(res, '/login?e=500');

  const b = req.body || {};
  if (b.captcha) return captchaCheck(req, res);
  if (b.access_token) return isHuman(req) ? googleLogin(req, res) : json(res, 403, { error: 'Complete the reCAPTCHA again' });
  if (!isHuman(req)) return go(res, '/login?e=c');
  const email = String(b.email || '').trim().toLowerCase().slice(0, 200);
  const mobile = tail(b.mobile);
  const password = String(b.password || '').slice(0, 200);
  const addr = ip(req);
  const ua = String(req.headers['user-agent'] || '').slice(0, 300);

  const since = encodeURIComponent(new Date(Date.now() - WINDOW_MIN * 60000).toISOString());
  const fails = await sb(`admin_login_history?ip_address=eq.${encodeURIComponent(addr)}&success=eq.false&created_at=gte.${since}&select=id&limit=${MAX_FAILS}`);
  if (fails.ok && fails.data.length >= MAX_FAILS) return go(res, '/login?e=429');

  const a = await sb(`admin_accounts?email=eq.${encodeURIComponent(email)}&select=id,mobile,password_hash,is_active&limit=1`);
  if (!a.ok) return go(res, '/login?e=500');
  const row = a.data[0];

  const passOk = await bcrypt.compare(password, row ? row.password_hash : DUMMY);
  const ok = !!row && row.is_active && passOk && mobile.length >= 6 && tail(row.mobile) === mobile;

  const log = { admin_id: row ? row.id : null, email_tried: email, ip_address: addr, user_agent: ua, success: ok, device_fingerprint: fingerprint(b) };
  if (!ok) {
    await sb('admin_login_history', { method: 'POST', body: log, prefer: 'return=minimal' });
    return go(res, '/login?e=1');
  }

  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + SESSION_HOURS * 3600000).toISOString();
  const s = await sb('admin_sessions', {
    method: 'POST', prefer: 'return=minimal',
    body: { admin_id: row.id, token_hash: sha(token), ip_address: addr, expires_at: expires }
  });
  if (!s.ok) return go(res, '/login?e=500');
  await sb('admin_login_history', { method: 'POST', body: log, prefer: 'return=minimal' });

  res.setHeader('Set-Cookie', cookieStr(token, SESSION_HOURS * 3600));
  return go(res, '/dashboard');
};
