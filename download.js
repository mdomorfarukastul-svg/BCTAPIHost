const { sb, json, guard } = require('./_lib');

module.exports = async (req, res) => {
  const admin = await guard(req, res, ['GET']);
  if (!admin) return;
  const id = String((req.query || {}).id || '');
  if (!/^\d+$/.test(id)) return json(res, 400, { error: 'Bad id' });
  const r = await sb(`api_files?id=eq.${id}&select=file_name,content&limit=1`);
  const f = r.ok && r.data[0];
  if (!f) return json(res, 404, { error: 'Not found' });
  res.statusCode = 200;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${f.file_name.replace(/[^A-Za-z0-9._-]/g, '_')}"`);
  res.setHeader('Cache-Control', 'no-store');
  res.end(f.content);
};
