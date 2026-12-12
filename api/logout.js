const { sb, json, guard, cookieStr } = require('./_lib');
module.exports = async (req, res) => {
  const admin = await guard(req, res, ['POST']);
  if (!admin) return;
  await sb(`admin_sessions?id=eq.${admin.sessionId}`, { method: 'DELETE' });
  res.setHeader('Set-Cookie', cookieStr('', 0));
  json(res, 200, { ok: true });
};
