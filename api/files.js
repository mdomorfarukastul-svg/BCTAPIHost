const { sb, json, guard } = require('./_lib');

module.exports = async (req, res) => {
  const admin = await guard(req, res, ['GET', 'DELETE']);
  if (!admin) return;
  const q = req.query || {};

  if (req.method === 'GET' && q.id !== undefined) {   // view one file's code
    if (!/^\d+$/.test(String(q.id))) return json(res, 400, { error: 'Bad id' });
    const v = await sb(`api_files?id=eq.${q.id}&select=id,file_name,size_bytes,content,folders(name)&limit=1`);
    const x = v.ok && v.data[0];
    if (!x) return json(res, 404, { error: 'Not found' });
    return json(res, 200, { id: x.id, name: x.file_name, folder: x.folders && x.folders.name, size: x.size_bytes, content: x.content });
  }

  if (req.method === 'DELETE') {
    if (!/^\d+$/.test(String(q.id || ''))) return json(res, 400, { error: 'Bad id' });
    const r = await sb(`api_files?id=eq.${q.id}`, { method: 'DELETE' });
    return r.ok ? json(res, 200, { ok: true }) : json(res, 500, { error: 'Could not delete' });
  }

  const name = String(q.folder || '').toLowerCase();
  if (!/^[a-z0-9_-]{1,32}$/.test(name)) return json(res, 400, { error: 'Bad folder' });
  const f = await sb(`folders?name=eq.${name}&select=id&limit=1`);
  if (!f.ok || !f.data[0]) return json(res, 404, { error: 'Folder not found' });
  const r = await sb(`api_files?folder_id=eq.${f.data[0].id}&select=id,file_name,size_bytes,created_at&order=created_at.desc`);
  if (!r.ok) return json(res, 500, { error: 'Could not load files' });
  json(res, 200, { files: r.data.map(x => ({ id: x.id, name: x.file_name, size: x.size_bytes, created_at: x.created_at })) });
};
