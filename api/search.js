// Admin search across every file on the site (including bot users' files).
// ?q=name        files whose name contains "name", in any folder
// ?q=12/         every file in folder 12
// ?q=12/name     files containing "name" inside folder 12
const { sb, json, guard } = require('./_lib');

module.exports = async (req, res) => {
  const admin = await guard(req, res, ['GET']);
  if (!admin) return;

  let term = String((req.query || {}).q || '').trim().toLowerCase().slice(0, 80);
  let folder = null;
  const slash = term.indexOf('/');
  if (slash >= 0) { folder = term.slice(0, slash); term = term.slice(slash + 1); }
  term = term.replace(/\.php$/, '');

  if (folder !== null && !/^[a-z0-9_-]{1,32}$/.test(folder)) return json(res, 400, { error: 'Folder names use letters, numbers, - or _.' });
  if (!/^[a-z0-9._-]*$/.test(term)) return json(res, 400, { error: 'Search with letters, numbers, . _ - only.' });
  if (!term && folder === null) return json(res, 200, { files: [] });

  let path = 'api_files?select=id,file_name,size_bytes,created_at,folders!inner(name,owner_user_id)&order=created_at.desc&limit=50';
  if (term) path += `&file_name=ilike.*${term}*`;
  if (folder !== null) path += `&folders.name=eq.${folder}`;
  const r = await sb(path);
  if (!r.ok) return json(res, 500, { error: 'Search failed' });
  json(res, 200, {
    files: r.data.map(x => ({
      id: x.id, name: x.file_name, size: x.size_bytes, created_at: x.created_at,
      folder: x.folders.name, owner: x.folders.owner_user_id
    }))
  });
};
