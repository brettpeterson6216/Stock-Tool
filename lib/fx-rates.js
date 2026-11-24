"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   Exchange rates for turning foreign companies' reported figures into US
   dollars: the Federal Reserve's H.10 noon buying rates in New York, read
   from the St. Louis Fed's daily series (FRED, no key needed).

   Every series is stored as units of the currency per US dollar, whichever
   way FRED quotes it (EUR, GBP, AUD and NZD are quoted as dollars per unit
   and are inverted here).

   Income-statement and cash-flow figures cover a period, so they are
   converted at the average of the daily rates in that period; balance-sheet
   figures are a position on a day, so they use the rate on that day (or the
   last business day before it). This is how companies translate foreign
   subsidiaries under ASC 830 / IAS 21.

   Read once a day per currency; if FRED cannot be reached the last good
   series is kept. In tests nothing is fetched: series are injected.
   ═══════════════════════════════════════════════════════════════════════════ */

const DAY = 864e5;
const FRED = "https://fred.stlouisfed.org/graph/fredgraph.csv?id=";
const SINCE = "2012-01-01";

/* H.10 coverage. `usdPer`: FRED quotes US dollars per unit. */
const SERIES = Object.freeze({
  AUD: { id: "DEXUSAL", usdPer: true },
  BRL: { id: "DEXBZUS" }, CAD: { id: "DEXCAUS" }, CHF: { id: "DEXSZUS" }, CNY: { id: "DEXCHUS" },
  DKK: { id: "DEXDNUS" }, EUR: { id: "DEXUSEU", usdPer: true }, GBP: { id: "DEXUSUK", usdPer: true },
  HKD: { id: "DEXHKUS" }, INR: { id: "DEXINUS" }, JPY: { id: "DEXJPUS" }, KRW: { id: "DEXKOUS" },
  LKR: { id: "DEXSLUS" }, MXN: { id: "DEXMXUS" }, MYR: { id: "DEXMAUS" }, NOK: { id: "DEXNOUS" },
  NZD: { id: "DEXUSNZ", usdPer: true }, SEK: { id: "DEXSDUS" }, SGD: { id: "DEXSIUS" }, THB: { id: "DEXTHUS" },
  TWD: { id: "DEXTAUS" }, ZAR: { id: "DEXSFUS" },
});

/* How each currency is written next to a figure. */
const NAMES = Object.freeze({
  AUD: ["Australian dollars", "A$"], BRL: ["Brazilian reais", "R$"], CAD: ["Canadian dollars", "C$"], CHF: ["Swiss francs", "CHF "],
  CNY: ["Chinese yuan (RMB)", "RMB "], DKK: ["Danish kroner", "DKK "], EUR: ["euros", "€"], GBP: ["British pounds", "£"],
  HKD: ["Hong Kong dollars", "HK$"], INR: ["Indian rupees", "₹"], JPY: ["Japanese yen", "¥"], KRW: ["South Korean won", "₩"],
  LKR: ["Sri Lankan rupees", "LKR "], MXN: ["Mexican pesos", "MX$"], MYR: ["Malaysian ringgit", "RM "], NOK: ["Norwegian kroner", "NOK "],
  NZD: ["New Zealand dollars", "NZ$"], SEK: ["Swedish kronor", "SEK "], SGD: ["Singapore dollars", "S$"], THB: ["Thai baht", "฿"],
  TWD: ["New Taiwan dollars", "NT$"], ZAR: ["South African rand", "R "], USD: ["US dollars", "$"],
});

/* Pure: FRED's two-column CSV → { days: [...], perUsd: [...] }, oldest first.
   Holidays are "." and are skipped. */
function parseSeries(text, usdPer = false) {
  const days = [], perUsd = [];
  const lines = String(text || "").trim().split(/\r?\n/);
  for (let i = 1; i < lines.length; i += 1) {
    const [d, v] = lines[i].split(",");
    const n = Number(v);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(d || "").trim()) || !v || v.trim() === "." || !Number.isFinite(n) || n <= 0) continue;
    days.push(d.trim());
    perUsd.push(usdPer ? 1 / n : n);
  }
  return { days, perUsd };
}

/* Index of the last observation on or before `day` (binary search). */
function lastAtOrBefore(s, day) {
  let lo = 0, hi = s.days.length - 1, hit = -1;
  while (lo <= hi) { const mid = (lo + hi) >> 1; if (s.days[mid] <= day) { hit = mid; lo = mid + 1; } else hi = mid - 1; }
  return hit;
}

/* Pure: the rate on a day — the last business day on or before it, at most
   ten days back (so a year-end on a holiday weekend still has a rate). */
function rateOn(s, day) {
  if (!s || !s.days.length || !day) return null;
  const i = lastAtOrBefore(s, day);
  if (i < 0 || (Date.parse(day) - Date.parse(s.days[i])) / DAY > 10) return null;
  return s.perUsd[i];
}

/* Pure: the average daily rate over [start, end]. Needs at least half the
   period's business days to be present, or there is no average to report. */
function rateAverage(s, start, end) {
  if (!s || !s.days.length || !start || !end || end < start) return null;
  const a = lastAtOrBefore(s, start), b = lastAtOrBefore(s, end);
  let sum = 0, n = 0;
  for (let i = Math.max(0, a); i <= b; i += 1) if (s.days[i] >= start) { sum += s.perUsd[i]; n += 1; }
  const businessDays = ((Date.parse(end) - Date.parse(start)) / DAY + 1) * 5 / 7;
  if (!n || n < businessDays * 0.5) return null;
  return sum / n;
}

const cache = new Map();     // currency → { at, series }
const inflight = new Map();

async function series(currency, { fetchImpl = globalThis.fetch } = {}) {
  const cur = String(currency || "").toUpperCase();
  const spec = SERIES[cur];
  if (!spec) return null;
  const hit = cache.get(cur);
  if (hit && Date.now() - hit.at < DAY) return hit.series;
  if (process.env.NODE_ENV === "test") return hit ? hit.series : null;
  if (inflight.has(cur)) return inflight.get(cur);
  const p = (async () => {
    try {
      const r = await fetchImpl(`${FRED}${spec.id}&cosd=${SINCE}`, { headers: { "User-Agent": "ImpliedLens/1.0" }, signal: AbortSignal.timeout(9000) });
      const s = r.ok ? parseSeries(await r.text(), !!spec.usdPer) : null;
      if (s && s.days.length > 250) cache.set(cur, { at: Date.now(), series: s });
      else if (hit) cache.set(cur, { at: Date.now() - DAY + 3600e3, series: hit.series });   // retry in an hour
    } catch (_) {
      if (hit) cache.set(cur, { at: Date.now() - DAY + 3600e3, series: hit.series });
    }
    return cache.get(cur)?.series || null;
  })().finally(() => inflight.delete(cur));
  inflight.set(cur, p);
  return p;
}

/* Tests: put a series in place of FRED. */
function _inject(currency, s) { cache.set(String(currency).toUpperCase(), { at: Date.now(), series: s }); }
function _clear() { cache.clear(); }

const SOURCE = "Federal Reserve H.10 noon buying rates in New York (via FRED)";

module.exports = { SERIES, NAMES, SOURCE, parseSeries, rateOn, rateAverage, series, _inject, _clear };
