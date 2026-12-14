const { sb, json, guard } = require('./_lib');
const RESERVED = ['api', 'login', 'dashboard', 'index', 'assets'];

module.exports = async (req, res) => {
  const admin = await guard(req, res, ['GET', 'POST']);
  if (!admin) return;

  if (req.method === 'GET') {
    // Only folders the admin made. Bot users' folders (named by serial number) are found through search.
    const r = await sb('folders?owner_user_id=is.null&select=id,name,api_files(count)&order=name.asc');
    if (!r.ok) return json(res, 500, { error: 'Could not load folders' });
    return json(res, 200, { folders: r.data.map(f => ({ name: f.name, count: (f.api_files && f.api_files[0] && f.api_files[0].count) || 0 })) });
  }

  const name = String((req.body || {}).name || '').trim().toLowerCase();
  if (!/^[a-z0-9_-]{1,32}$/.test(name)) return json(res, 400, { error: 'Use letters, numbers, - or _ (max 32).' });
  if (RESERVED.includes(name)) return json(res, 400, { error: 'This name is reserved.' });
  const r = await sb('folders', { method: 'POST', body: { name }, prefer: 'return=minimal' });
  if (r.status === 409) return json(res, 409, { error: 'Folder already exists.' });
  if (!r.ok) return json(res, 500, { error: 'Could not create folder' });
  json(res, 200, { ok: true });
};
