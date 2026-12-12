const { json, guard } = require('./_lib');
module.exports = async (req, res) => {
  const admin = await guard(req, res, ['GET']);
  if (admin) json(res, 200, { name: admin.name });
};
