// ============================================================
//  IndexNow: tell Bing (and the other engines that share IndexNow) when a
//  public page is new or has meaningfully changed, instead of waiting for a
//  crawl. https://www.indexnow.org
//
//  · Only URLs that are already in the sitemap, so canonicals and noindex
//    rules are respected: nothing here makes a page indexable.
//  · A page is submitted when it is new, or when its fingerprint changes:
//      - written pages (lessons, guide, blog, comparisons, About…): a hash of
//        the file on disk, so a deploy that changes the text resubmits it;
//      - /stock/T pages: the figures that move only when a company files new
//        results (revenue growth, net margin, and the growth, profitability
//        and health grades). Daily price moves never trigger a submission.
//    /stock pages without a summary (noindex) are left out.
//  · Runs a few minutes after boot and then once a day, in production only.
//  · The key is public by design: IndexNow checks it at /<key>.txt.
// ============================================================
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const DEFAULT_KEY = "a225b84620d96ace86b314fa397011f4";
const KEY = /^[A-Za-z0-9-]{8,128}$/.test(process.env.INDEXNOW_KEY || "") ? process.env.INDEXNOW_KEY : DEFAULT_KEY;
const ENDPOINT = "https://api.indexnow.org/indexnow";
const PUBLIC = path.join(__dirname, "..", "public");
const ROOT = path.join(__dirname, "..");

const sha = s => crypto.createHash("sha1").update(s).digest("hex").slice(0, 16);

/* The file behind a written page, or null when the page is generated per
   request (the home page and app pages, which change with data). */
function fileFor(pagePath) {
  const p = pagePath.replace(/\/$/, "");
  if (!/^\/[a-z0-9/-]+$/.test(p)) return null;
  for (const f of [path.join(PUBLIC, p + ".html"), path.join(PUBLIC, "app", p.slice(1) + ".html")]) {
    if (f.startsWith(PUBLIC) && fs.existsSync(f)) return f;
  }
  return null;
}

/* What the stock page says that only changes with new filings. */
function stockFingerprint(summary) {
  if (!summary) return null;
  const r = summary.raw || {};
  const g = {};
  (summary.factors || []).forEach(f => { g[f.key] = f.grade; });
  const fix = v => (typeof v === "number" && Number.isFinite(v) ? v.toFixed(1) : "");
  return sha([fix(r.revenueGrowth), fix(r.netMargin), g.growth || "", g.profitability || "", g.health || ""].join("|"));
}

/* Pure: which entries are new or changed since the stored fingerprints. */
function changed(entries, stored) {
  return entries.filter(e => e.fingerprint && stored.get(e.url) !== e.fingerprint);
}

async function currentEntries(baseUrl) {
  const { buildSitemapXml } = require("./acquisition-tickers");
  const root = String(baseUrl).replace(/\/$/, "");
  const urls = [...buildSitemapXml(root).matchAll(/<loc>([^<]+)<\/loc>/g)].map(m => m[1]);
  const summary = require("./company-summary");
  const out = [];
  for (const url of urls) {
    const p = url.slice(root.length) || "/";
    const stock = p.match(/^\/stock\/([A-Z0-9.-]+)$/);
    if (stock) {
      const sm = await summary.forTicker(stock[1]).catch(() => null);
      out.push({ url, fingerprint: stockFingerprint(sm) });
      continue;
    }
    const file = fileFor(p);
    out.push({ url, fingerprint: file ? sha(fs.readFileSync(file)) : null });
  }
  return out;
}

async function submit(host, urls) {
  const res = await fetch(ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json; charset=utf-8" },
    body: JSON.stringify({ host, key: KEY, keyLocation: `https://${host}/${KEY}.txt`, urlList: urls }),
    signal: AbortSignal.timeout(20000),
  });
  return res.status;
}

let running = false;
async function run({ db, baseUrl }) {
  if (running) return { skipped: "running" };
  running = true;
  try {
    const host = new URL(baseUrl).host;
    await db.execute(`CREATE TABLE IF NOT EXISTS indexnow_urls (
      url TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, submitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
    const stored = new Map((await db.execute("SELECT url, fingerprint FROM indexnow_urls")).rows.map(r => [r.url, r.fingerprint]));
    const todo = changed(await currentEntries(baseUrl), stored);
    if (!todo.length) return { submitted: 0 };
    let sent = 0;
    for (let i = 0; i < todo.length; i += 1000) {
      const batch = todo.slice(i, i + 1000);
      const status = await submit(host, batch.map(e => e.url));
      if (status !== 200 && status !== 202) {
        console.warn(`[indexnow] submission answered ${status}; will retry next run`);
        break;
      }
      for (const e of batch) {
        await db.execute({
          sql: `INSERT INTO indexnow_urls (url, fingerprint, submitted_at) VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(url) DO UPDATE SET fingerprint = excluded.fingerprint, submitted_at = excluded.submitted_at`,
          args: [e.url, e.fingerprint],
        });
      }
      sent += batch.length;
    }
    if (sent) console.log(`[indexnow] submitted ${sent} new or changed page(s)`);
    return { submitted: sent };
  } catch (e) {
    console.warn("[indexnow] run failed:", e.message);
    return { error: e.message };
  } finally {
    running = false;
  }
}

/* Production only, and only for the real site: a staging or local server
   must never announce URLs it does not serve. */
function enabled(baseUrl) {
  if (process.env.INDEXNOW_DISABLED === "1") return false;
  if (process.env.NODE_ENV !== "production") return false;
  try { return /(^|\.)impliedlens\.com$/.test(new URL(baseUrl).host); } catch (_) { return false; }
}

module.exports = { KEY, run, enabled, changed, stockFingerprint, fileFor };
