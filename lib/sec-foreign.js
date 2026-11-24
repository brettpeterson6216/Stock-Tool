"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   Foreign filers: reading companies that report to the SEC on Form 20-F,
   40-F and 6-K, in their own currency, and putting them on the same footing
   as a US company's 10-K and 10-Q.

   Three things differ from a US filer, and each is handled here:

     · Currency. TSMC reports in New Taiwan dollars, ASML in euros, Alibaba in
       Chinese yuan. Every figure in the reporting currency is converted to US
       dollars at Federal Reserve H.10 rates (lib/fx-rates.js): period figures
       at the period's average rate, balance-sheet figures at the rate on the
       balance-sheet date. Each converted fact keeps the original value, the
       currency and the rate, so the pages can show exactly what was done.
       The "convenience translation" some filers add (one year in USD at a
       single year-end rate) is dropped in favour of the consistent series.

     · Share basis. Most foreign companies trade in New York as American
       Depositary Shares, and one ADS can stand for several ordinary shares
       (TSMC: 5, Alibaba: 8, Toyota: 10) or a fraction of one (Sanofi: ½).
       Filings report per ordinary share; the quoted price is per ADS. Share
       counts are divided by the ratio and per-share figures multiplied by it,
       so EPS, P/E and market value match the price people see. Ratios come
       from the cover page of each company's latest 20-F (checked Nov 2026).

     · Lag. data.sec.gov's companyfacts API has not been picking up filings
       tagged with the 2025 IFRS taxonomy (TSMC's 20-F of April 2026 is
       missing from it). For foreign filers, XBRL filings the API does not yet
       include are read from the filing's own XBRL instance document, so the
       latest annual report is used as soon as it is filed.
   ═══════════════════════════════════════════════════════════════════════════ */

const fx = require("./fx-rates");

/* Ordinary shares per US-listed share. Direct listings (Spotify, Shopify,
   Nu, ASML's New York shares…) are 1 and need no entry. */
const ADS_RATIO = Object.freeze({
  TSM: 5, BABA: 8, TM: 10, JD: 2, PDD: 4, BIDU: 8, HDB: 3, IBN: 2, SONY: 1, NVO: 1, NVS: 1, TCOM: 1, SE: 1, NIO: 1,
  MUFG: 1, SHEL: 2, DEO: 4, UL: 1, INFY: 1, HSBC: 5, BTI: 1, BHP: 2, GSK: 2, SNY: 0.5, RIO: 1,
  EDU: 10, BILI: 1, XPEV: 2, LI: 2, YMM: 20, FUTU: 8, ZTO: 1, IQ: 7, HTHT: 10, TME: 2, NTES: 5, VIPS: 0.2,
  PKX: 0.25, WB: 1, QFIN: 2, AMX: 20, TAL: 1 / 3, KB: 1,
});

const ANNUAL_FOREIGN = /^(20-F|40-F)/;
const ANNUAL_ANY = /^(10-K|20-F|40-F)/;
const XBRL_FOREIGN_FORMS = new Set(["20-F", "20-F/A", "40-F", "40-F/A", "6-K", "6-K/A"]);
const TAXES = ["us-gaap", "ifrs-full"];

/* Concepts whose units say what currency the statements are in. */
const CURRENCY_CONCEPTS = ["Assets", "Revenues", "Revenue", "RevenueFromContractsWithCustomers", "RevenueFromContractWithCustomerExcludingAssessedTax",
  "NetIncomeLoss", "ProfitLoss", "ProfitLossAttributableToOwnersOfParent", "StockholdersEquity", "Equity", "EquityAttributableToOwnersOfParent",
  "CashAndCashEquivalents", "CashAndCashEquivalentsAtCarryingValue", "LiabilitiesAndStockholdersEquity", "EquityAndLiabilities"];

const isMoney = u => /^[A-Z]{3}$/.test(u);
const isMoneyPerShare = u => /^[A-Z]{3}\/shares$/.test(u);

/* Pure: who this filer is. The reporting currency is the currency most of
   the latest annual report's headline figures are in (a convenience USD
   column is always the minority). */
function profile(facts, ticker = "") {
  const rows = [];
  for (const tax of TAXES) {
    const t = facts?.facts?.[tax] || {};
    for (const c of CURRENCY_CONCEPTS) for (const [u, list] of Object.entries(t[c]?.units || {})) {
      if (!isMoney(u) || !Array.isArray(list)) continue;
      for (const f of list) if (f && f.form) rows.push({ u, form: f.form, filed: f.filed || "", accn: f.accn || "" });
    }
  }
  const annual = rows.filter(r => ANNUAL_ANY.test(r.form)).sort((a, b) => a.filed.localeCompare(b.filed));
  const latest = annual.at(-1) || rows.slice().sort((a, b) => a.filed.localeCompare(b.filed)).at(-1) || null;
  const tally = {};
  for (const r of rows) if (!latest || r.accn === latest.accn) tally[r.u] = (tally[r.u] || 0) + 1;
  const currency = Object.entries(tally).sort((a, b) => b[1] - a[1])[0]?.[0] || "USD";
  const annualForm = latest ? (latest.form.match(/^(10-K|20-F|40-F)/) || [null])[0] : null;
  const foreign = !!annualForm && ANNUAL_FOREIGN.test(annualForm);
  const lastFiled = form => rows.filter(r => r.form.startsWith(form)).map(r => r.filed).sort().at(-1) || null;
  const recent = d => d && Date.now() - Date.parse(d) < 460 * 864e5;
  const interimForm = foreign ? (recent(lastFiled("6-K")) ? "6-K" : null) : (lastFiled("10-Q") ? "10-Q" : null);
  const t = String(ticker || "").toUpperCase();
  const known = Object.prototype.hasOwnProperty.call(ADS_RATIO, t);
  return {
    foreign, currency, annualForm, interimForm,
    adsRatio: known ? ADS_RATIO[t] : 1,
    adsRatioConfirmed: known || !foreign,
  };
}

/* Pure: a copy of `facts` in US dollars per US-listed share.
   `rates` is the reporting currency's daily series (null for USD filers, or
   when no rate is available — then nothing in that currency is kept, rather
   than mislabelled). */
function normalize(facts, { ticker = "", rates = null, prof = null } = {}) {
  const p = prof || profile(facts, ticker);
  const cur = p.currency, ratio = p.adsRatio || 1;
  const fxInfo = fx.SERIES[cur] || null;
  const basis = {
    ...p,
    currencyName: (fx.NAMES[cur] || [cur])[0], symbol: (fx.NAMES[cur] || [null, cur + " "])[1],
    converted: cur !== "USD" && !!rates,
    unsupported: cur !== "USD" && !fxInfo,
    fxSource: cur !== "USD" ? fx.SOURCE : null,
    fxSeries: fxInfo ? fxInfo.id : null,
  };
  if (cur === "USD" && ratio === 1) return Object.assign({ ...facts }, { basis });

  const conv = (f, perShare) => {
    const rate = f.start ? fx.rateAverage(rates, f.start, f.end) : fx.rateOn(rates, f.end);
    if (!rate) return null;
    return { ...f, val: (f.val / rate) * (perShare ? ratio : 1), orig: f.val, cur, rate, rateKind: f.start ? "average" : "end" };
  };
  const out = { ...facts, facts: {} };
  for (const [tax, concepts] of Object.entries(facts?.facts || {})) {
    const t = {};
    for (const [name, c] of Object.entries(concepts || {})) {
      const units = c?.units || {};
      const has = u => Array.isArray(units[u]) && units[u].length > 0;
      const next = {};
      const push = (u, list) => { if (list.length) next[u] = (next[u] || []).concat(list); };
      for (const [u, list] of Object.entries(units)) {
        if (!Array.isArray(list)) continue;
        const ok = f => f && Number.isFinite(Number(f.val));
        if (cur !== "USD" && u === cur) { if (rates) push("USD", list.filter(ok).map(f => conv(f, false)).filter(Boolean)); }
        else if (cur !== "USD" && u === cur + "/shares") { if (rates) push("USD/shares", list.filter(ok).map(f => conv(f, true)).filter(Boolean)); }
        else if (u === "USD") { if (cur === "USD" || !has(cur)) push("USD", list); }
        else if (u === "USD/shares") {
          if (cur === "USD") push("USD/shares", ratio === 1 ? list : list.filter(ok).map(f => ({ ...f, val: f.val * ratio, perOrdinary: f.val })));
          else if (!has(cur + "/shares")) push("USD/shares", list);
        }
        else if (u === "shares") push("shares", ratio === 1 ? list : list.filter(ok).map(f => ({ ...f, val: f.val / ratio, ordinary: f.val })));
        else if (isMoney(u) || isMoneyPerShare(u)) { /* another currency (a breakdown): left out */ }
        else push(u, list);
      }
      if (Object.keys(next).length) t[name] = { ...c, units: next };
    }
    out.facts[tax] = t;
  }
  out.basis = basis;
  return out;
}

/* ── XBRL instance documents ──────────────────────────────────────────────
   Pure: the plain (non-dimensional) numeric facts of an XBRL instance, as
   { taxonomy: { concept: { unit: [{ start, end, val }] } } }. Facts with a
   segment or scenario (a breakdown by product, region…) are skipped, as
   companyfacts skips them. */
function parseInstance(xml) {
  const text = String(xml || "");
  const ctx = new Map();
  for (const m of text.matchAll(/<(?:xbrli:)?context\b[^>]*\bid="([^"]+)"[^>]*>([\s\S]*?)<\/(?:xbrli:)?context>/g)) {
    if (/<(?:xbrli:)?(segment|scenario)\b/.test(m[2])) continue;
    const s = m[2].match(/<(?:xbrli:)?startDate>\s*([^<\s]+)/), e = m[2].match(/<(?:xbrli:)?endDate>\s*([^<\s]+)/), i = m[2].match(/<(?:xbrli:)?instant>\s*([^<\s]+)/);
    if (s && e) ctx.set(m[1], { start: s[1].slice(0, 10), end: e[1].slice(0, 10) });
    else if (i) ctx.set(m[1], { start: null, end: i[1].slice(0, 10) });
  }
  const units = new Map();
  for (const m of text.matchAll(/<(?:xbrli:)?unit\b[^>]*\bid="([^"]+)"[^>]*>([\s\S]*?)<\/(?:xbrli:)?unit>/g)) {
    const measures = [...m[2].matchAll(/<(?:xbrli:)?measure>\s*([^<\s]+)\s*<\/(?:xbrli:)?measure>/g)].map(a => a[1].replace(/^[\w-]+:/, ""));
    units.set(m[1], /divide/.test(m[2]) ? measures[0] + "/" + measures[1] : measures[0]);
  }
  const out = {};
  const seen = new Set();
  for (const m of text.matchAll(/<(us-gaap|ifrs-full|dei):([A-Za-z0-9_]+)\b([^>]*?)>([^<]*)<\/\1:\2>/g)) {
    const attrs = m[3];
    const c = (attrs.match(/\bcontextRef="([^"]+)"/) || [])[1];
    const period = c && ctx.get(c);
    if (!period) continue;
    const raw = m[4].trim();
    if (!/^-?\d+(\.\d+)?(e-?\d+)?$/i.test(raw)) continue;
    const unitId = (attrs.match(/\bunitRef="([^"]+)"/) || [])[1];
    const unit = unitId ? units.get(unitId) : null;
    if (!unit) continue;
    const key = m[1] + "|" + m[2] + "|" + c + "|" + unit;
    if (seen.has(key)) continue;
    seen.add(key);
    const tax = (out[m[1]] = out[m[1]] || {});
    const concept = (tax[m[2]] = tax[m[2]] || {});
    (concept[unit] = concept[unit] || []).push({ start: period.start, end: period.end, val: Number(raw) });
  }
  return out;
}

/* Pure: `facts` plus the facts of filings it does not yet include.
   `filings`: [{ accn, form, filed, facts: parseInstance(...) }]. */
function mergeFilings(facts, filings) {
  if (!filings || !filings.length) return facts;
  const out = { ...facts, facts: { ...(facts?.facts || {}) } };
  const touched = new Set();
  for (const fl of filings) {
    for (const [tax, concepts] of Object.entries(fl.facts || {})) {
      if (!touched.has(tax)) { out.facts[tax] = { ...(out.facts[tax] || {}) }; touched.add(tax); }
      for (const [name, byUnit] of Object.entries(concepts)) {
        const prev = out.facts[tax][name];
        const units = { ...(prev?.units || {}) };
        for (const [u, list] of Object.entries(byUnit)) {
          units[u] = (units[u] || []).concat(list.map(f => ({ ...(f.start ? { start: f.start } : {}), end: f.end, val: f.val, accn: fl.accn, form: fl.form, filed: fl.filed, fromInstance: true })));
        }
        out.facts[tax][name] = { ...(prev || { label: name }), units };
      }
    }
  }
  return out;
}

/* Pure: the XBRL filings in a submissions index that `facts` lacks, newest
   first. Only foreign annual and interim forms, filed within ~15 months. */
function missingFilings(facts, sub, { limit = 4, now = Date.now() } = {}) {
  const have = new Set();
  for (const tax of TAXES) for (const c of Object.values(facts?.facts?.[tax] || {})) for (const list of Object.values(c?.units || {})) for (const f of list || []) if (f?.accn) have.add(f.accn);
  const r = sub?.filings?.recent || {};
  const out = [];
  for (let i = 0; i < (r.form || []).length && out.length < limit; i += 1) {
    if (!XBRL_FOREIGN_FORMS.has(r.form[i]) || !Number(r.isXBRL?.[i])) continue;
    if (now - Date.parse(r.filingDate[i]) > 460 * 864e5) break;
    if (have.has(r.accessionNumber[i])) continue;
    out.push({ accn: r.accessionNumber[i], form: r.form[i], filed: r.filingDate[i], primary: r.primaryDocument?.[i] || null });
  }
  return out;
}

const instanceCache = new Map();   // accn → parsed facts (filings never change)

async function instanceFacts(cik, filing, { secJson, secText }) {
  if (instanceCache.has(filing.accn)) return instanceCache.get(filing.accn);
  const dir = `https://www.sec.gov/Archives/edgar/data/${Number(cik)}/${filing.accn.replace(/-/g, "")}`;
  const idx = await secJson(`${dir}/index.json`, 12000);
  const items = idx?.directory?.item || [];
  const inst = items.find(x => /_htm\.xml$/i.test(x.name))
    || items.filter(x => /\.xml$/i.test(x.name) && !/(_cal|_def|_lab|_pre|FilingSummary|MetaLinks)/i.test(x.name)).sort((a, b) => Number(b.size || 0) - Number(a.size || 0))[0];
  const parsed = inst ? parseInstance(await secText(`${dir}/${inst.name}`, 30000)) : {};
  instanceCache.set(filing.accn, parsed);
  if (instanceCache.size > 150) instanceCache.delete(instanceCache.keys().next().value);
  return parsed;
}

/* Everything above, for one company: catch up on filings companyfacts lacks
   (foreign filers only), then convert to US dollars per US-listed share.
   Never throws: on any failure the facts come back as they were, with a
   basis that says what could not be done. `waitMs` bounds how long a page
   waits for a filing to download; the download carries on and is used on
   the next request. */
async function prepare(facts, { ticker = "", cik = null, waitMs = 9000, fetchSubmissions = null } = {}) {
  if (!facts || !facts.facts) return facts;
  let merged = facts, pending = false;
  let prof = profile(facts, ticker);
  if (prof.foreign && cik) {
    try {
      const sec = require("./sec-fundamentals");
      const sub = fetchSubmissions ? await fetchSubmissions() : await sec.submissions(ticker);
      const todo = missingFilings(facts, sub);
      if (todo.length) {
        const job = Promise.all(todo.map(f => instanceFacts(cik, f, sec).then(parsed => ({ ...f, facts: parsed })).catch(() => null)));
        const done = await Promise.race([job, new Promise(r => setTimeout(() => r(null), waitMs))]);
        if (done) merged = mergeFilings(facts, done.filter(Boolean));
        else pending = true;
      }
    } catch (_) { /* keep what companyfacts has */ }
    prof = profile(merged, ticker);
  }
  let rates = null;
  if (prof.currency !== "USD") { try { rates = await fx.series(prof.currency); } catch (_) { rates = null; } }
  const out = normalize(merged, { ticker, rates, prof });
  out.basis.pending = pending;
  out.basis.fromInstance = merged !== facts;
  return out;
}

module.exports = { ADS_RATIO, profile, normalize, parseInstance, mergeFilings, missingFilings, prepare, _instanceCache: instanceCache };
