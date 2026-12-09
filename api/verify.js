
const crypto = require('crypto');

const DAYS = 30;
const MAX_FAILS = 8, LOCK_MS = 10 * 60 * 1000;
const fails = new Map();            
let signKey = null;

function key() {
  if (signKey) return signKey;
  signKey = process.env.TOKEN_SECRET
    ? Buffer.from(process.env.TOKEN_SECRET)
    : crypto.pbkdf2Sync(process.env.APP_PASSWORD, 'midi-to-grab-token-v1', 100000, 32, 'sha256');
  return signKey;
}
const sign = msg => crypto.createHmac('sha256', key()).update(msg).digest('base64url');
const same = (a, b) => {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};
const validToken = t => {
  const [exp, sig] = String(t || '').split('.');
  return !!exp && !!sig && Number(exp) > Date.now() && same(sig, sign(exp));
};

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGIN || '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  if (!process.env.APP_PASSWORD) return res.status(500).json({ ok: false, error: 'APP_PASSWORD is not set' });

  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body || {};


  if (body.token) return validToken(body.token) ? res.status(200).json({ ok: true }) : res.status(401).json({ ok: false });

  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
  const rec = fails.get(ip) || { n: 0, until: 0 };
  if (rec.until > Date.now()) return res.status(429).json({ ok: false });

  if (typeof body.password === 'string' && same(body.password, process.env.APP_PASSWORD)) {
    fails.delete(ip);
    const exp = String(Date.now() + DAYS * 864e5);
    return res.status(200).json({ ok: true, token: exp + '.' + sign(exp) });
  }
  rec.n += 1;
  if (rec.n >= MAX_FAILS) { rec.n = 0; rec.until = Date.now() + LOCK_MS; }
  fails.set(ip, rec);
  await new Promise(r => setTimeout(r, 700));
  return res.status(401).json({ ok: false });
};
