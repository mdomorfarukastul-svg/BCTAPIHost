const bcrypt = require('bcryptjs');
const { sb, sha, ip, ready, cookieStr, SESSION_HOURS, crypto } = require('./_lib');

// Only used so a wrong email costs the same time as a wrong password.
const DUMMY = '$2y$12$EWzWztjE3YL6Uc3PsEL9HeSj15DNfkhPz5tcx05W5ttq/lDb1D07O';
const MAX_FAILS = 8;          // failed attempts per IP ...
const WINDOW_MIN = 15;        // ... within this many minutes

const go = (res, loc) => {
  res.statusCode = 303;
  res.setHeader('Location', loc);
  res.setHeader('Cache-Control', 'no-store');
  res.end();
};
const tail = s => String(s || '').replace(/\D/g, '').slice(-10);

module.exports = async (req, res) => {
  if (req.method !== 'POST') return go(res, '/login');
  if (!ready()) return go(res, '/login?e=500');

  const b = req.body || {};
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

  const log = { admin_id: row ? row.id : null, email_tried: email, ip_address: addr, user_agent: ua, success: ok };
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
