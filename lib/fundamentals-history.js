"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   Quarterly fundamentals history from SEC XBRL company facts.

   Turns a companyfacts document into one row per fiscal quarter — revenue,
   gross profit, operating income, net income, diluted EPS, operating cash
   flow, capex, free cash flow and diluted shares — for the growth charts.

   Three things the raw facts do not give you directly, handled here:
     · Cash-flow statements in a 10-Q are year-to-date (3, 6, 9 months). The
       quarter is the difference between consecutive year-to-date figures that
       share the same fiscal-year start.
     · A 10-K reports the full year, not the fourth quarter. Q4 is the full
       year less the nine-month figure (same rule as above).
     · Companies change tags over time (Revenues → RevenueFromContract…), and
       some report a total and a subset in the same filing. Revenue takes the
       largest figure reported for the quarter; every other metric takes the
       first tag in its priority list that has a value.

   Every derived value is flagged so the UI can say so.
   ═══════════════════════════════════════════════════════════════════════════ */

/* US filers' 10-K and 10-Q, and foreign filers' annual 20-F / 40-F and the
   6-K reports some of them tag in XBRL (Arm, TD Bank). */
const FORMS = new Set(["10-K", "10-K/A", "10-Q", "10-Q/A", "10-KT", "10-KT/A", "20-F", "20-F/A", "40-F", "40-F/A", "6-K", "6-K/A"]);

const METRICS = Object.freeze({
  revenue: {
    concepts: [
      "Revenues", "RevenueFromContractWithCustomerExcludingAssessedTax", "RevenueFromContractWithCustomerIncludingAssessedTax",
      "SalesRevenueNet", "SalesRevenueGoodsNet", "SalesRevenueServicesNet", "RevenuesNetOfInterestExpense",
      "Revenue", "RevenueFromContractsWithCustomers",
    ],
    pick: "max", cumulative: true,
  },
  grossProfit: { concepts: ["GrossProfit"], cumulative: true },
  costOfRevenue: { concepts: ["CostOfRevenue", "CostOfGoodsAndServicesSold", "CostOfGoodsSold", "CostOfGoodsAndServiceExcludingDepreciationDepletionAndAmortization", "CostOfSales"], cumulative: true },
  operatingIncome: { concepts: ["OperatingIncomeLoss", "ProfitLossFromOperatingActivities"], cumulative: true },
  /* IFRS: profit attributable to the parent's owners before the total that
     includes minority interests (as NetIncomeLoss is under US GAAP). */
  netIncome: { concepts: ["NetIncomeLoss", "ProfitLossAttributableToOwnersOfParent", "ProfitLossAttributableToOrdinaryEquityHoldersOfParentEntity", "ProfitLoss", "NetIncomeLossAvailableToCommonStockholdersBasic"], cumulative: true },
  eps: { concepts: ["EarningsPerShareDiluted", "EarningsPerShareBasicAndDiluted", "DilutedEarningsLossPerShare", "EarningsPerShareBasic", "BasicAndDilutedEarningsLossPerShare", "BasicEarningsLossPerShare"], cumulative: true, units: ["USD/shares"] },
  operatingCashFlow: {
    concepts: ["NetCashProvidedByUsedInOperatingActivities", "NetCashProvidedByUsedInOperatingActivitiesContinuingOperations", "CashFlowsFromUsedInOperatingActivities"],
    cumulative: true,
  },
  capex: {
    concepts: ["PaymentsToAcquirePropertyPlantAndEquipment", "PaymentsToAcquireProductiveAssets", "PaymentsForCapitalImprovements",
      "PaymentsToAcquireOtherPropertyPlantAndEquipment", "PurchaseOfPropertyPlantAndEquipmentClassifiedAsInvestingActivities",
      "PurchaseOfPropertyPlantAndEquipmentIntangibleAssetsOtherThanGoodwillInvestmentPropertyAndOtherNoncurrentAssets"],
    cumulative: true,
  },
  shares: {
    concepts: ["WeightedAverageNumberOfDilutedSharesOutstanding", "WeightedAverageNumberOfShareOutstandingBasicAndDiluted",
      "WeightedAverageNumberOfSharesOutstandingBasic", "AdjustedWeightedAverageShares", "WeightedAverageShares"],
    cumulative: false, units: ["shares"],
  },
});

const DAY = 86400000;
function days(a, b) { return (new Date(b) - new Date(a)) / DAY; }
/* 12-17 weeks: a 53-week year's long quarter (Costco's 17-week Q4) is 119 days. */
function isQuarter(d) { return d >= 70 && d <= 125; }
function finite(v) { return typeof v === "number" && Number.isFinite(v); }

/* All facts for one concept, newest filing per (start, end). */
/* A fact filed before a split is in pre-split units. Restate it (shares up,
   per-share down) by every split that happened after it was filed, so a
   filing from 2023 and one from 2026 describe the same share. */
function splitFactor(filed, splits) {
  if (!splits || !splits.length || !filed) return 1;
  const t = Date.parse(filed + "T00:00:00Z") / 1000;
  let f = 1;
  for (const sp of splits) if (sp.date > t) f *= sp.ratio;
  return f;
}

function conceptRows(facts, concept, units, splits) {
  const tax = facts?.facts?.["us-gaap"]?.[concept] ? facts.facts["us-gaap"][concept]
    : facts?.facts?.["ifrs-full"]?.[concept] ? facts.facts["ifrs-full"][concept] : null;
  if (!tax || !tax.units) return [];
  const prefer = units || ["USD", "USD/shares", "shares"];
  const unit = prefer.find(u => Array.isArray(tax.units[u]) && tax.units[u].length)
    || (units ? null : Object.keys(tax.units).find(u => Array.isArray(tax.units[u]) && tax.units[u].length));
  if (!unit) return [];
  const best = new Map();
  const perShare = /\/shares$/.test(unit), shareCount = unit === "shares";
  for (const raw of tax.units[unit]) {
    if (!raw || !finite(raw.val) || !raw.start || !raw.end || !FORMS.has(raw.form)) continue;
    let f = raw;
    if (perShare || shareCount) {
      const k = splitFactor(raw.filed, splits);
      if (k !== 1) f = { ...raw, val: perShare ? raw.val / k : raw.val * k };
    }
    const key = f.start + "|" + f.end;
    const prev = best.get(key);
    if (!prev || String(f.filed || "") > String(prev.filed || "")) best.set(key, f);
  }
  return [...best.values()];
}

/* Quarter values for one concept: direct three-month facts, then quarters
   recovered from consecutive year-to-date facts with the same start. */
function conceptQuarters(rows, cumulative) {
  const out = new Map();   // end -> { val, derived }
  for (const r of rows) {
    if (isQuarter(days(r.start, r.end))) out.set(r.end, { val: r.val, derived: false, filed: r.filed, form: r.form, accn: r.accn, orig: r.orig, cur: r.cur });
  }
  if (!cumulative) return out;
  const byStart = new Map();
  for (const r of rows) {
    const d = days(r.start, r.end);
    if (d < 70 || d > 380) continue;
    if (!byStart.has(r.start)) byStart.set(r.start, []);
    byStart.get(r.start).push(r);
  }
  for (const list of byStart.values()) {
    list.sort((a, b) => a.end.localeCompare(b.end));
    for (let i = 1; i < list.length; i++) {
      const prev = list[i - 1], cur = list[i];
      if (out.has(cur.end)) continue;
      if (!isQuarter(days(prev.end, cur.end))) continue;
      out.set(cur.end, { val: cur.val - prev.val, derived: true, filed: cur.filed, form: cur.form, accn: cur.accn,
        orig: finite(cur.orig) && finite(prev.orig) ? cur.orig - prev.orig : undefined, cur: cur.cur });
    }
  }
  /* Some filers give only three-month figures in their 10-Qs (no
     year-to-date). Then Q4 is the full year less the three quarters inside it. */
  for (const r of rows) {
    const d = days(r.start, r.end);
    if (d < 340 || d > 380 || out.has(r.end)) continue;
    const inside = [...out.entries()].filter(([end]) => end > r.start && end < r.end);
    if (inside.length !== 3) continue;
    const origs = inside.map(([, v]) => v.orig);
    out.set(r.end, { val: r.val - inside.reduce((s, [, v]) => s + v.val, 0), derived: true, filed: r.filed, form: r.form, accn: r.accn,
      orig: finite(r.orig) && origs.every(finite) ? r.orig - origs.reduce((s, v) => s + v, 0) : undefined, cur: r.cur });
  }
  return out;
}

function metricQuarters(facts, spec, splits) {
  const perConcept = spec.concepts.map(c => conceptQuarters(conceptRows(facts, c, spec.units, splits), spec.cumulative));
  const merged = new Map();
  const ends = new Set();
  perConcept.forEach(m => m.forEach((_, end) => ends.add(end)));
  for (const end of ends) {
    if (spec.pick === "max") {
      let best = null;
      perConcept.forEach(m => { const v = m.get(end); if (v && (!best || v.val > best.val)) best = v; });
      if (best) merged.set(end, best);
    } else {
      for (const m of perConcept) { const v = m.get(end); if (v) { merged.set(end, v); break; } }
    }
  }
  return merged;
}

/* The same fiscal quarter can carry end dates a day or two apart across tags
   (52/53-week calendars). Snap ends within 6 days of each other together. */
function canonicalEnds(maps) {
  const all = [...new Set(maps.flatMap(m => [...m.keys()]))].sort();
  const canon = new Map();
  let anchor = null;
  for (const e of all) {
    if (anchor && days(anchor, e) <= 6) canon.set(e, anchor);
    else { anchor = e; canon.set(e, e); }
  }
  return canon;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/* Quarters that end with a calendar quarter are labelled "Q2 2026". Fiscal
   quarters that don't (NVIDIA's end in Jan/Apr/Jul/Oct, Costco's in
   Nov/Feb/May/Aug) are labelled by the month they end, "Jul 2026", rather
   than squeezed into a calendar quarter they mostly aren't in. */
function calendarLabel(end) {
  const d = new Date(end + "T00:00:00Z");
  /* A quarter that closes in the first few days of a month belongs to the
     month before (e.g. Apple's 52/53-week quarters ending Dec 28 or Jan 1). */
  const shifted = d.getUTCDate() <= 7 ? new Date(d.getTime() - 10 * DAY) : d;
  const m = shifted.getUTCMonth(), y = shifted.getUTCFullYear();
  const q = Math.floor(m / 3) + 1;
  const aligned = m % 3 === 2;
  return { q, year: y, label: aligned ? "Q" + q + " " + y : MONTHS[m] + " " + y };
}

/* Where a quarter's figures came from: the filing (form, date, accession
   number) and, for a foreign filer, the currency it reported in and the
   rate used to convert it (units per US dollar). A derived quarter (Q4 =
   full year less nine months) names the annual report it came out of. */
function sourceOf(v) {
  if (!v) return null;
  const s = { form: v.form || null, filed: v.filed || null, accn: v.accn || null, derived: !!v.derived };
  if (v.cur && finite(v.orig) && finite(v.val) && v.val !== 0) { s.currency = v.cur; s.orig = v.orig; s.rate = v.orig / v.val; }
  return s;
}

function buildQuarterlyHistory(facts, { maxQuarters = 40, splits = [] } = {}) {
  const series = {};
  for (const [key, spec] of Object.entries(METRICS)) series[key] = metricQuarters(facts, spec, splits);
  const canon = canonicalEnds([series.revenue, series.netIncome, series.operatingCashFlow, series.eps]);
  const snapped = {};
  for (const [key, m] of Object.entries(series)) {
    const s = new Map();
    m.forEach((v, end) => {
      const c = canon.get(end) || end;
      if (!s.has(c)) s.set(c, v);
    });
    snapped[key] = s;
  }
  const ends = [...new Set([...snapped.revenue.keys(), ...snapped.netIncome.keys()])].sort();
  const rows = ends.map(end => {
    const g = k => snapped[k].get(end);
    const val = k => (g(k) ? g(k).val : null);
    const rev = val("revenue");
    let gp = val("grossProfit");
    let gpDerived = !!(g("grossProfit") && g("grossProfit").derived);
    if (gp == null && rev != null && val("costOfRevenue") != null) { gp = rev - val("costOfRevenue"); gpDerived = true; }
    const ocf = val("operatingCashFlow"), capex = val("capex");
    const cal = calendarLabel(end);
    const derived = [];
    for (const k of Object.keys(METRICS)) if (g(k) && g(k).derived) derived.push(k);
    if (gpDerived && !derived.includes("grossProfit")) derived.push("grossProfit");
    return {
      end, label: cal.label, q: cal.q, year: cal.year,
      revenue: rev, grossProfit: gp, operatingIncome: val("operatingIncome"), netIncome: val("netIncome"),
      eps: val("eps"), operatingCashFlow: ocf, capex: capex == null ? null : Math.abs(capex),
      freeCashFlow: ocf != null && capex != null ? ocf - Math.abs(capex) : null,
      shares: val("shares"), price: null, derived, src: sourceOf(g("revenue") || g("netIncome")),
    };
  });

  /* Keep only an unbroken run of quarters ending at the latest one: a gap
     would make trailing-twelve-month sums and growth rates wrong. */
  let start = rows.length - 1;
  while (start > 0 && isQuarter(days(rows[start - 1].end, rows[start].end))) start--;
  const run = rows.slice(start).slice(-maxQuarters);

  run.splits = (splits || []).map(sp => ({ date: new Date(sp.date * 1000).toISOString().slice(0, 10), ratio: sp.ratio }));

  /* Weighted diluted shares are not reported for Q4 by most filers and can't
     be subtracted out of the annual figure; carry the nearest reported
     quarter across a single-quarter gap. */
  for (let i = 0; i < run.length; i++) {
    if (run[i].shares != null) continue;
    const prev = run[i - 1] && run[i - 1].shares, next = run[i + 1] && run[i + 1].shares;
    if (prev != null && next != null) run[i].shares = Math.sqrt(prev * next);
    else if (prev != null) run[i].shares = prev;
    else if (next != null) run[i].shares = next;
    if (run[i].shares != null) run[i].derived.push("shares");
  }
  return run;
}

/* One row per fiscal year, from annual reports only (10-K, 20-F, 40-F).
   For companies that report quarters without machine-readable figures
   (most 20-F filers put them in 6-K press releases), this is the history
   there is. Same fields and source notes as the quarterly rows. */
const ANNUAL_FORM = /^(10-K|20-F|40-F)/;
function annualHistory(facts, { maxYears = 8 } = {}) {
  const series = {};
  for (const [key, spec] of Object.entries(METRICS)) {
    const perConcept = spec.concepts.map(c => {
      const m = new Map();
      for (const r of conceptRows(facts, c, spec.units, [])) {
        if (!ANNUAL_FORM.test(r.form || "")) continue;
        const d = days(r.start, r.end);
        if (d < 340 || d > 380) continue;
        m.set(r.end, { val: r.val, derived: false, filed: r.filed, form: r.form, accn: r.accn, orig: r.orig, cur: r.cur, start: r.start });
      }
      return m;
    });
    const merged = new Map();
    const ends = new Set();
    perConcept.forEach(m => m.forEach((_, end) => ends.add(end)));
    for (const end of ends) {
      if (spec.pick === "max") {
        let best = null;
        perConcept.forEach(m => { const v = m.get(end); if (v && (!best || v.val > best.val)) best = v; });
        if (best) merged.set(end, best);
      } else for (const m of perConcept) { const v = m.get(end); if (v) { merged.set(end, v); break; } }
    }
    series[key] = merged;
  }
  const canon = canonicalEnds([series.revenue, series.netIncome]);
  const snapped = {};
  for (const [key, m] of Object.entries(series)) {
    const s = new Map();
    m.forEach((v, end) => { const c = canon.get(end) || end; if (!s.has(c)) s.set(c, v); });
    snapped[key] = s;
  }
  const ends = [...new Set([...snapped.revenue.keys(), ...snapped.netIncome.keys()])].sort();
  return ends.map(end => {
    const g = k => snapped[k].get(end);
    const val = k => (g(k) ? g(k).val : null);
    const rev = val("revenue");
    let gp = val("grossProfit");
    if (gp == null && rev != null && val("costOfRevenue") != null) gp = rev - val("costOfRevenue");
    const ocf = val("operatingCashFlow"), capex = val("capex");
    const d = new Date(end + "T00:00:00Z");
    const shifted = d.getUTCDate() <= 7 ? new Date(d.getTime() - 10 * DAY) : d;
    const m = shifted.getUTCMonth(), y = shifted.getUTCFullYear();
    return {
      end, start: (g("revenue") || g("netIncome"))?.start || null,
      label: m === 11 ? "FY" + y : "FY " + MONTHS[m] + " " + y, year: y,
      revenue: rev, grossProfit: gp, operatingIncome: val("operatingIncome"), netIncome: val("netIncome"),
      eps: val("eps"), operatingCashFlow: ocf, capex: capex == null ? null : Math.abs(capex),
      freeCashFlow: ocf != null && capex != null ? ocf - Math.abs(capex) : null,
      shares: val("shares"), src: sourceOf(g("revenue") || g("netIncome")),
    };
  }).slice(-maxYears);
}

/* Older quarters keep the share count and EPS of the filing they came from;
   only the last two or three years get restated after a stock split. Left
   alone, NVIDIA's EPS falls 10x and its share count rises 10x overnight in
   2024. A quarter-on-quarter jump in diluted shares that lands on a whole
   split ratio is treated as a split: earlier shares are scaled up and earlier
   per-share figures down by the same ratio. Prices from Yahoo are already
   split-adjusted. */
function adjustForSplits(rows) {
  const splits = [];
  for (let i = rows.length - 1; i > 0; i--) {
    const b = rows[i].shares;
    let p = i - 1;
    while (p >= 0 && !(rows[p].shares > 0)) p--;       // skip gaps (e.g. Q4)
    if (p < 0 || !(b > 0)) continue;
    const a = rows[p].shares;
    const r = b / a;
    let ratio = null;
    if (r >= 1.8) { const n = Math.round(r); if (Math.abs(r - n) / n < 0.06) ratio = n; else if (Math.abs(r - 1.5) < 0.05) ratio = 1.5; }
    else if (r <= 0.56) { const n = Math.round(1 / r); if (Math.abs(1 / r - n) / n < 0.06) ratio = 1 / n; }
    if (!ratio) continue;
    splits.push({ end: rows[i].end, ratio });
    /* Per-share figures in the gap quarter(s) come from the same older filings. */
    for (let j = 0; j < i; j++) {
      if (rows[j].shares != null) rows[j].shares *= ratio;
      if (rows[j].eps != null) rows[j].eps /= ratio;
      if (rows[j].price != null) rows[j].price /= ratio;
    }
  }
  rows.splits = splits;
  return rows;
}

/* Close on or before each quarter end, from a price series [{time, close}]. */
function attachPrices(rows, prices) {
  if (!Array.isArray(prices) || !prices.length) return rows;
  const sorted = prices.filter(p => p && finite(p.close) && finite(p.time)).sort((a, b) => a.time - b.time);
  for (const row of rows) {
    const t = Date.parse(row.end + "T23:59:59Z") / 1000;
    let lo = 0, hi = sorted.length - 1, hit = -1;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (sorted[mid].time <= t) { hit = mid; lo = mid + 1; } else hi = mid - 1; }
    if (hit >= 0 && t - sorted[hit].time <= 12 * 86400) row.price = sorted[hit].close;
  }
  return rows;
}

module.exports = { METRICS, FORMS, buildQuarterlyHistory, annualHistory, attachPrices, adjustForSplits, conceptQuarters, calendarLabel };
