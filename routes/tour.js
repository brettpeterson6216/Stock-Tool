/* The home page tour ("Focus the lens"), for signed-out visitors.

   GET /api/tour returns everything the tour draws, in the shape of
   public/app/tour-data.json (the dated snapshot the page was designed on):
   the example company's price and last 63 daily candles with their
   indicators, its LensScore, a worked projection, its latest quarter from
   the SEC filing, the lessons and the plans.

   Each part is rebuilt from live data when it can be and otherwise kept from
   the snapshot, so the page always has something true and dated to show.
   Nothing here counts against anyone's daily analyses, and nothing fetches
   on a visitor's request beyond what the site already caches: the result is
   held for an hour and built at most once at a time. */
"use strict";

const fs = require("fs");
const path = require("path");
const express = require("express");

const prices = require("../lib/prices");
const peers = require("../lib/peer-universe");
const universeGrades = require("../lib/universe-grades");
const { getPublicProductConfig, PRODUCT_CONFIG } = require("../lib/product-config");
const founding = require("../lib/founding");

const router = express.Router();
const TICKER = "AMZN";
const SNAPSHOT_FILE = path.join(__dirname, "..", "public", "app", "tour-data.json");
const TTL_MS = 60 * 60 * 1000;
const LABEL = { value: "Value", growth: "Growth", profitability: "Profitability", health: "Financial health", momentum: "Momentum" };
const ORDER = ["value", "growth", "profitability", "health", "momentum"];

const finite = v => typeof v === "number" && Number.isFinite(v);
const r1 = v => Math.round(v * 10) / 10;
const r2 = v => Math.round(v * 100) / 100;

function snapshot() {
  return JSON.parse(fs.readFileSync(SNAPSHOT_FILE, "utf8"));
}

/* ── Indicators, the same definitions the chart uses ────────────────────── */
function sma(values, n) {
  return values.map((_, i) => (i + 1 < n ? null : values.slice(i + 1 - n, i + 1).reduce((a, b) => a + b, 0) / n));
}
function ema(values, n) {
  const k = 2 / (n + 1); let prev = null;
  return values.map((v, i) => {
    if (i + 1 < n) return null;
    prev = prev === null ? values.slice(0, n).reduce((a, b) => a + b, 0) / n : v * k + prev * (1 - k);
    return prev;
  });
}
function rsi(values, n = 14) {
  const out = values.map(() => null); let gain = 0, loss = 0;
  for (let i = 1; i < values.length; i++) {
    const d = values[i] - values[i - 1], g = Math.max(d, 0), l = Math.max(-d, 0);
    if (i <= n) { gain += g; loss += l; if (i === n) { gain /= n; loss /= n; out[i] = loss === 0 ? 100 : 100 - 100 / (1 + gain / loss); } continue; }
    gain = (gain * (n - 1) + g) / n; loss = (loss * (n - 1) + l) / n;
    out[i] = loss === 0 ? 100 : 100 - 100 / (1 + gain / loss);
  }
  return out;
}
function macd(values) {
  const fast = ema(values, 12), slow = ema(values, 26);
  const line = values.map((_, i) => (fast[i] === null || slow[i] === null ? null : fast[i] - slow[i]));
  const start = line.findIndex(v => v !== null);
  const sig = start < 0 ? line.map(() => null) : line.slice(0, start).map(() => null).concat(ema(line.slice(start), 9));
  return { line, sig };
}

/* Daily candles as the tour draws them: [MM-DD, o, h, l, c, volume/100k, MA20, MA50, RSI14, MACD, signal]. */
async function liveBars() {
  const j = await prices.getChart(TICKER, { range: "1y", interval: "1d" });
  const res = j && j.chart && j.chart.result && j.chart.result[0];
  const q = res && res.indicators && res.indicators.quote && res.indicators.quote[0];
  if (!res || !q || !Array.isArray(res.timestamp)) return null;
  const rows = res.timestamp.map((ts, i) => ({ day: new Date(ts * 1000).toISOString().slice(0, 10), o: q.open[i], h: q.high[i], l: q.low[i], c: q.close[i], v: q.volume[i] }))
    .filter(r => [r.o, r.h, r.l, r.c].every(finite));
  if (rows.length < 120) return null;
  const close = rows.map(r => r.c);
  const ma20 = sma(close, 20), ma50 = sma(close, 50), rs = rsi(close), m = macd(close);
  const keep = rows.slice(-63).map((r, k) => {
    const i = rows.length - 63 + k;
    return [r.day.slice(5), r2(r.o), r2(r.h), r2(r.l), r2(r.c), finite(r.v) ? Math.round(r.v / 1e5) : 0,
      r2(ma20[i]), r2(ma50[i]), r2(rs[i]), r2(m.line[i]), r2(m.sig[i])];
  });
  if (keep.some(r => r.slice(6).some(v => !finite(v)))) return null;
  const last = rows.at(-1), prev = rows.at(-2);
  return { rows: keep, asOf: last.day, price: r2(last.c), dayChangePct: r2((last.c / prev.c - 1) * 100), meta: res.meta || {} };
}

/* The LensScore and its five grades, from the stored universe the screener uses. */
function liveScore() {
  const g = universeGrades.current().byTicker.get(TICKER);
  if (!g || !finite(g.score) || !g.grades) return null;
  const pct = g.percentiles || {};
  const grades = ORDER.map(k => ({ key: k, name: LABEL[k], grade: g.grades[k] || null, beatsPct: finite(pct[k]) ? Math.round(pct[k]) : null }));
  if (grades.some(x => !x.grade || x.beatsPct === null)) return null;
  return { score: g.score, rank: g.groupRank, peers: g.groupCount, group: g.groupName, grades };
}

/* A worked example in the Projection Lab: base case at the company's own
   three-year revenue growth and today's net margin, exit P/E 20; bear and
   bull move growth by 40%, margin by 15% and the P/E by 20%. Earnings per
   share grow with revenue and change with margin, so
   price = (price / P/E) x (1 + g)^years x (margin / today's margin) x exit P/E. */
function projection(price, pe, margin, growth3y, asOf, base) {
  if (![price, pe, margin, growth3y].every(finite) || pe <= 0 || margin <= 0) return null;
  const years = 5, exitPE = 20, eps = price / pe;
  const spec = [["Bear", 0.6, 0.85, 0.8], ["Base", 1, 1, 1], ["Bull", 1.4, 1.15, 1.2]];
  const cases = spec.map(([name, gk, mk, pk]) => {
    const g = growth3y * gk, m = margin * mk, p = exitPE * pk;
    const future = eps * Math.pow(1 + g / 100, years) * (m / margin) * p;
    return { name, growthPct: r1(g), netMarginPct: r1(m), exitPE: Math.round(p), price2031: Math.round(future), perYearPct: r1((Math.pow(future / price, 1 / years) - 1) * 100) };
  });
  return { ...base, example: true, exitPE, netMarginPct: r1(margin), years, endYear: Number(String(asOf).slice(0, 4)) + years, cases };
}

/* The latest quarter against the same quarter a year earlier, from the 10-Q. */
async function liveFinancials() {
  const { loadCompanyFacts } = require("../lib/stock-research");
  const { buildQuarterlyHistory } = require("../lib/fundamentals-history");
  const company = await loadCompanyFacts(TICKER);
  const quarters = buildQuarterlyHistory(company.facts);
  const now = quarters.at(-1);
  if (!now || !now.end || !now.src || !now.src.accn) return null;
  const want = new Date(Date.parse(now.end + "T12:00:00Z") - 365 * 864e5);
  const then = quarters.filter(q => Math.abs(Date.parse(q.end + "T12:00:00Z") - want) < 20 * 864e5).at(-1);
  if (!then) return null;
  const mm = v => (finite(v) ? Math.round(v / 1e6) : null);
  const line = (label, key, colour) => ({ line: label, now: key === "eps" ? now.eps : mm(now[key]), then: key === "eps" ? then.eps : mm(then[key]), colour });
  const cost = q => (finite(q.revenue) && finite(q.grossProfit) ? q.revenue - q.grossProfit : null);
  const rows = [
    line("Net sales", "revenue", "good-if-up"),
    { line: "Cost of sales", now: mm(cost(now)), then: mm(cost(then)), colour: "neutral" },
    line("Gross profit", "grossProfit", "good-if-up"),
    line("Operating income", "operatingIncome", "good-if-up"),
    line("Net income", "netIncome", "good-if-up"),
    line("Diluted EPS", "eps", "good-if-up"),
  ];
  if (rows.some(r => !finite(r.now) || !finite(r.then) || r.then === 0)) return null;
  const label = end => {
    const d = new Date(end + "T12:00:00Z");
    return { long: d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }), q: `Q${Math.floor(d.getUTCMonth() / 3) + 1} ${d.getUTCFullYear()}` };
  };
  const a = label(now.end), b = label(then.end);
  const form = now.src.form || "10-Q";
  const cik = Number(company.cik);
  return {
    period: `Quarter ended ${a.long} vs ${b.long}`, ended: a.long, cols: [a.q, b.q], form,
    units: "USD millions, except EPS",
    source: `${company.name || TICKER} Form ${form}, accession ${now.src.accn}`,
    url: cik ? `https://www.sec.gov/Archives/edgar/data/${cik}/${String(now.src.accn).replace(/-/g, "")}/` : null,
    rows,
  };
}

async function build() {
  const data = snapshot();
  const live = [];
  const C = data.company;

  try {
    const bars = await liveBars();
    if (bars) {
      data.bars.rows = bars.rows;
      Object.assign(C, { asOf: bars.asOf, price: bars.price, dayChangePct: bars.dayChangePct });
      live.push("price");
    }
  } catch (_) { /* keep the snapshot */ }

  /* The ratios are only used next to a live price, so the page never mixes
     today's P/E with the snapshot's price or the other way round. */
  const row = peers.get(TICKER);
  const m = live.includes("price") && row && row.m;
  if (m) {
    if (finite(m.peTTM) && m.peTTM > 0) C.pe = r1(m.peTTM);
    if (finite(m.netProfitMarginTTM)) C.netMarginPct = r1(m.netProfitMarginTTM);
    if (finite(m.revenueGrowthTTMYoy)) C.revenueGrowthTTMPct = r1(m.revenueGrowthTTMYoy);
    if (finite(m.revenueGrowth3Y)) C.revenueGrowth3yPct = r1(m.revenueGrowth3Y);
    live.push("metrics");
  }
  /* Today's P/E follows today's price: the stored ratio is as of the last grading. */
  if (m && finite(m.peTTM) && finite(row.px) && row.px > 0) C.pe = r1(m.peTTM * C.price / row.px);

  if (m) {
    const p = projection(C.price, C.pe, C.netMarginPct, C.revenueGrowth3yPct, C.asOf, {});
    if (p) data.projection = p;
  }

  const s = liveScore();
  if (s) { data.score = s; live.push("score"); }

  try {
    const f = await liveFinancials();
    if (f) { data.financials = f; live.push("financials"); }
  } catch (_) { /* keep the snapshot */ }

  try {
    const { lessons } = require("../public/lessons-data.js");
    data.lessons = lessons.map((l, i) => ({ n: i + 1, level: l.group, title: l.title, minutes: l.minutes, url: `/learn/${l.slug}` }));
  } catch (_) { /* keep the snapshot */ }

  const cfg = getPublicProductConfig(PRODUCT_CONFIG);
  const t = founding.terms();
  data.plans = {
    guestDailyAnalyses: cfg.analysisLimits.guestDaily,
    free: { price: "$0", dailyAnalyses: cfg.analysisLimits.registeredFreeDaily },
    pro: { monthly: cfg.pricing.monthly.formatted, annual: cfg.pricing.annual.formatted, trialDays: cfg.trial.days, cardRequired: cfg.trial.requiresCard },
    founding: t.enabled ? { price: `${t.price} a year`, seats: t.seats, until: t.endsOn, url: "/founding" } : null,
  };
  data.live = live;
  return data;
}

let cache = { at: 0, body: null }, building = null;
async function get() {
  if (cache.body && Date.now() - cache.at < TTL_MS) return cache.body;
  if (!building) {
    building = build().then(body => { cache = { at: Date.now(), body }; return body; }).finally(() => { building = null; });
  }
  /* A slow source should never hold the page: answer with what we have. */
  const quick = cache.body || snapshot();
  return Promise.race([building, new Promise(r => setTimeout(() => r(quick), 2500).unref())]);
}

router.get("/tour", async (_req, res) => {
  try {
    const body = await get();
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(body);
  } catch (e) {
    res.setHeader("Cache-Control", "no-store");
    res.json(snapshot());
  }
});

module.exports = router;
module.exports._test = { sma, ema, rsi, macd, projection, build, reset: () => { cache = { at: 0, body: null }; } };
