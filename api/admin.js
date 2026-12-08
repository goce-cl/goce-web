// Backend ÚNICO del panel /admin (una sola función para no pasar el límite de Vercel).
// Acciones por querystring ?action=...:
//   login  (POST {password})  -> verifica la clave y entrega un token firmado con vencimiento
//   check  (GET, Bearer token) -> dice si el token sigue válido
//   (Fase 2+) movimientos, etc. -> requieren token válido
//
// Seguridad:
// - La clave (ADMIN_PASSWORD) y el secreto de firma (ADMIN_SECRET) viven en variables de
//   entorno de Vercel, NUNCA en el código (el repo es público).
// - Fail-closed: si falta alguna variable, se rechaza todo.
// - Comparación de clave a prueba de ataques de tiempo (timingSafeEqual sobre hashes).
// - El token es HMAC(expiración, ADMIN_SECRET): no se puede falsificar sin el secreto.

const crypto = require("crypto");
const SECRET = process.env.ADMIN_SECRET || "";
const PASSWORD = process.env.ADMIN_PASSWORD || "";
const TTL_MS = 7 * 24 * 60 * 60 * 1000; // el token dura 7 días

function sha(s) { return crypto.createHash("sha256").update(String(s)).digest(); }

function passwordOK(input) {
  if (!PASSWORD || !SECRET) return false; // fail-closed: sin config, nadie entra
  try { return crypto.timingSafeEqual(sha(input || ""), sha(PASSWORD)); }
  catch (e) { return false; }
}

function sign(payload) { return crypto.createHmac("sha256", SECRET).update(payload).digest("hex"); }

function issueToken() {
  const exp = String(Date.now() + TTL_MS);
  return exp + "." + sign(exp);
}

function verifyToken(token) {
  if (!SECRET || !token) return false;
  const s = String(token);
  const i = s.indexOf(".");
  if (i < 0) return false;
  const payload = s.slice(0, i), sig = s.slice(i + 1), expect = sign(payload);
  if (sig.length !== expect.length) return false;
  try { if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return false; }
  catch (e) { return false; }
  const exp = parseInt(payload, 10);
  return !!exp && Date.now() < exp;
}

function bearer(req) {
  const h = (req.headers && (req.headers.authorization || req.headers.Authorization)) || "";
  if (/^Bearer /i.test(h)) return h.slice(7);
  return (req.query && req.query.t) || "";
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const action = (req.query && req.query.action) || "";
  let body = {};
  try { body = (typeof req.body === "string") ? JSON.parse(req.body || "{}") : (req.body || {}); } catch (e) {}

  // --- login ---
  if (action === "login") {
    if (req.method !== "POST") { res.status(405).json({ ok: false }); return; }
    await new Promise(r => setTimeout(r, 400)); // frena fuerza bruta
    if (!passwordOK(body.password || "")) { res.status(401).json({ ok: false, error: "clave" }); return; }
    res.status(200).json({ ok: true, token: issueToken() });
    return;
  }

  // --- check (¿el token sigue válido?) ---
  if (action === "check") {
    res.status(verifyToken(bearer(req)) ? 200 : 401).json({ ok: verifyToken(bearer(req)) });
    return;
  }

  // --- de aquí en adelante, todo exige token válido ---
  if (!verifyToken(bearer(req))) { res.status(401).json({ ok: false, error: "no-auth" }); return; }

  // (Fase 2) action === "movimientos" -> traer de Mercado Pago. Placeholder por ahora:
  res.status(200).json({ ok: true, pendiente: "Fase 2: movimientos de Mercado Pago" });
};
