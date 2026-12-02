// Allpay payment server (reference skeleton). No dependencies: node server.js
// Env: PORT, ALLOWED_ORIGIN (your app's origin), WEBHOOK_SECRET (from your provider), MOCK=1 (testing only)
const http = require("http"), crypto = require("crypto"), fs = require("fs");
const PORT = process.env.PORT || 3000, ORIGIN = process.env.ALLOWED_ORIGIN || "";
const SECRET = process.env.WEBHOOK_SECRET || "", MOCK = process.env.MOCK === "1", DB = process.env.DB_FILE || "./deposits.json";
const PUBLIC_URL = process.env.PUBLIC_URL || ("http://localhost:" + PORT); // this server's public https address
const JC = { merchant: process.env.JC_MERCHANT_ID, password: process.env.JC_PASSWORD, salt: process.env.JC_INTEGRITY_SALT,
  url: process.env.JC_CHECKOUT_URL }; // JazzCash hosted-checkout URL from your merchant docs (sandbox or live)
let deps = {}; try { deps = JSON.parse(fs.readFileSync(DB, "utf8")); } catch (e) {}
const save = () => fs.writeFileSync(DB, JSON.stringify(deps));

// JazzCash signature: HMAC-SHA256 (key = integrity salt) over  salt&value1&value2...  with values ordered by field name, empty values skipped.
// Verify this against the merchant documentation JazzCash gives you; confirm it in their sandbox before going live.
const jcHash = f => crypto.createHmac("sha256", JC.salt).update([JC.salt].concat(Object.keys(f).filter(k => k !== "pp_SecureHash" && f[k] !== "").sort().map(k => f[k])).join("&")).digest("hex").toUpperCase();
const pad = n => String(n).padStart(2, "0"), stamp = t => { const d = new Date(t); return d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + pad(d.getHours()) + pad(d.getMinutes()) + pad(d.getSeconds()); };
const esc = x => String(x).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");

// Returns the https checkout URL the app opens. Add Easypaisa / bank / card adapters as extra cases.
async function createCheckout(d) {
  if (MOCK) return "http://localhost:" + PORT + "/mock/pay/" + d.ref; // testing only
  if (d.method === "JazzCash") {
    const miss = [["JC_MERCHANT_ID", JC.merchant], ["JC_PASSWORD", JC.password], ["JC_INTEGRITY_SALT", JC.salt], ["JC_CHECKOUT_URL", JC.url]].filter(x => !x[1]).map(x => x[0]);
    if (miss.length) throw new Error("JazzCash is not configured, missing: " + miss.join(", "));
    d.txn = "T" + Date.now() + Math.floor(Math.random() * 1000);
    const f = { pp_Version: "1.1", pp_TxnType: "", pp_Language: "EN", pp_MerchantID: JC.merchant, pp_SubMerchantID: "", pp_Password: JC.password,
      pp_BankID: "TBANK", pp_ProductID: "RETL", pp_TxnRefNo: d.txn, pp_Amount: String(d.amount * 100), pp_TxnCurrency: "PKR",
      pp_TxnDateTime: stamp(Date.now()), pp_BillReference: "allpay", pp_Description: "Wallet deposit", pp_TxnExpiryDateTime: stamp(Date.now() + 3600e3),
      pp_ReturnURL: PUBLIC_URL + "/return/jazzcash", ppmpf_1: "", ppmpf_2: "", ppmpf_3: "", ppmpf_4: "", ppmpf_5: "" };
    f.pp_SecureHash = jcHash(f); d.form = { action: JC.url, fields: f };
    return PUBLIC_URL + "/pay/" + d.ref;
  }
  throw new Error(d.method + " is not connected yet");
}

function send(res, code, obj) {
  const h = { "Content-Type": "application/json", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Allow-Methods": "GET,POST,OPTIONS" };
  if (ORIGIN) h["Access-Control-Allow-Origin"] = ORIGIN;
  res.writeHead(code, h); res.end(JSON.stringify(obj));
}
const readBody = req => new Promise((ok, no) => { let b = ""; req.on("data", c => { b += c; if (b.length > 1e5) { req.destroy(); no(); } }); req.on("end", () => ok(b)); req.on("error", no); });

http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, "http://x"), p = u.pathname;
    if (req.method === "OPTIONS") return send(res, 204, {});
    if (req.method === "POST" && p === "/deposits") {
      const j = JSON.parse(await readBody(req) || "{}"), amount = j.amount;
      if (!Number.isInteger(amount) || amount < 100 || amount > 100000) return send(res, 400, { error: "bad amount" });
      if (["Easypaisa", "JazzCash", "Bank", "Card"].indexOf(j.method) < 0) return send(res, 400, { error: "bad method" });
      const ref = crypto.randomUUID();   // server-made reference; client value ignored
      const d = { ref, amount, method: j.method, status: "pending", at: Date.now() };
      const checkoutUrl = await createCheckout(d);
      deps[ref] = d; save();
      return send(res, 200, { ref, checkoutUrl });
    }
    let m = /^\/deposits\/([0-9a-f-]{36})$/.exec(p);
    if (req.method === "GET" && m) {
      const d = deps[m[1]]; if (!d) return send(res, 404, { error: "not found" });
      return send(res, 200, { ref: d.ref, status: d.status, amount: d.amount });
    }
    // Provider calls this when a payment finishes. Only this (signed) call can mark a deposit paid.
    if (req.method === "POST" && p === "/webhook") {
      if (!SECRET) return send(res, 503, { error: "webhook not configured" });
      const raw = await readBody(req), sig = String(req.headers["x-signature"] || "");
      const want = crypto.createHmac("sha256", SECRET).update(raw).digest("hex");
      if (sig.length !== want.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want))) return send(res, 401, { error: "bad signature" });
      const j = JSON.parse(raw), d = deps[j.ref];   // adapt field names to your provider's payload
      if (d && d.status === "pending" && ["paid", "failed", "cancelled"].indexOf(j.status) > -1 && (j.status !== "paid" || j.amount === d.amount)) { d.status = j.status; save(); }
      return send(res, 200, { ok: true });
    }
    m = /^\/pay\/([0-9a-f-]{36})$/.exec(p);   // auto-submitting form that sends the customer to the provider
    if (req.method === "GET" && m) {
      const d = deps[m[1]]; if (!d || !d.form || d.status !== "pending") return send(res, 404, { error: "not found" });
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end('<!doctype html><meta charset="utf-8"><body onload="document.forms[0].submit()"><p>Redirecting to payment page...</p><form method="post" action="' + esc(d.form.action) + '">' +
        Object.keys(d.form.fields).map(k => '<input type="hidden" name="' + esc(k) + '" value="' + esc(d.form.fields[k]) + '">').join("") + '<noscript><button>Continue</button></noscript></form>');
    }
    if (req.method === "POST" && p === "/return/jazzcash") {   // customer is sent back here by JazzCash
      const f = Object.fromEntries(new URLSearchParams(await readBody(req))), got = String(f.pp_SecureHash || "").toUpperCase();
      const want = JC.salt ? jcHash(f) : "", d = Object.values(deps).filter(x => x.txn && x.txn === f.pp_TxnRefNo)[0];
      const ok = want && got.length === want.length && crypto.timingSafeEqual(Buffer.from(got), Buffer.from(want));
      if (ok && d && d.status === "pending") { d.status = (f.pp_ResponseCode === "000" && f.pp_Amount === String(d.amount * 100)) ? "paid" : "failed"; save(); }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><p style='font:18px sans-serif;padding:24px'>" + (ok && d && d.status === "paid" ? "Payment received." : "Payment was not completed.") + " Return to Allpay and tap Check payment.</p>");
    }
    m = /^\/mock\/pay\/([0-9a-f-]{36})$/.exec(p);
    if (MOCK && req.method === "GET" && m && deps[m[1]]) { deps[m[1]].status = "paid"; save(); res.writeHead(200); return res.end("Mock payment marked paid"); }
    send(res, 404, { error: "not found" });
  } catch (e) { if (/not connected|not configured/.test(e.message)) return send(res, 501, { error: e.message }); send(res, 500, { error: "server error" }); }
}).listen(PORT, () => console.log("Allpay server on :" + PORT + (MOCK ? " (MOCK)" : "")));
