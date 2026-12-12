const { sb, json, guard } = require('./_lib');
const MAX_BYTES = 1000000;

module.exports = async (req, res) => {
  const admin = await guard(req, res, ['POST']);
  if (!admin) return;
  const b = req.body || {};
  const folder = String(b.folder || '').toLowerCase();
  const name = String(b.name || '');
  const content = typeof b.content === 'string' ? b.content : '';

  if (!/^[a-z0-9_-]{1,32}$/.test(folder)) return json(res, 400, { error: 'Bad folder' });
  if (!/^[A-Za-z0-9._-]{1,80}\.php$/i.test(name)) return json(res, 400, { error: 'Only .php files with a simple name.' });
  if (!content) return json(res, 400, { error: 'File is empty' });
  if (content.includes('\u0000')) return json(res, 400, { error: 'Invalid file' });
  const size = Buffer.byteLength(content);
  if (size > MAX_BYTES) return json(res, 413, { error: 'File is too large (max 1 MB).' });

  const f = await sb(`folders?name=eq.${folder}&select=id&limit=1`);
  if (!f.ok || !f.data[0]) return json(res, 404, { error: 'Folder not found' });
  const r = await sb('api_files?on_conflict=folder_id,file_name', {
    method: 'POST', prefer: 'resolution=merge-duplicates,return=minimal',
    body: { folder_id: f.data[0].id, file_name: name, content, size_bytes: size }
  });
  r.ok ? json(res, 200, { ok: true }) : json(res, 500, { error: 'Could not save file' });
};
