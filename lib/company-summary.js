"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   A company's LensScore and key figures for its public /stock page, from
   what the site already keeps for every graded company: the peer-universe
   row (figures from SEC filings and the licensed price, stored in the
   database) and its grades. Nothing is fetched here, so every published page
   can carry it on every request, including a crawler's first visit.

   Two kinds of figure, kept apart on the page:
     · reported: what the company's own filings say (growth, margins,
       returns, debt), as of its latest filing;
     · market: what the share price says (valuation multiples, the past
       year's return), as of the latest close.
   Nothing is estimated or forecast here, and a figure the row lacks is left
   out rather than shown as a dash.
   ═══════════════════════════════════════════════════════════════════════════ */

const peers = require("./peer-universe");
const universeGrades = require("./universe-grades");

const finite = v => typeof v === "number" && Number.isFinite(v);
const pct = (v, signed) => (finite(v) ? `${signed && v > 0 ? "+" : v < 0 ? "−" : ""}${Math.abs(v).toFixed(Math.abs(v) >= 100 ? 0 : 1)}%` : null);
const times = v => (finite(v) && v > 0 ? `${v.toFixed(v >= 100 ? 0 : 1)}×` : null);
const pts = v => (finite(v) ? `${v > 0 ? "+" : v < 0 ? "−" : ""}${Math.abs(v).toFixed(1)} pts` : null);
function money(millions) {
  if (!finite(millions) || millions <= 0) return null;
  const v = millions * 1e6;
  if (v >= 1e12) return `$${(v / 1e12).toFixed(2)}T`;
  if (v >= 1e9) return `$${(v / 1e9).toFixed(v >= 1e11 ? 0 : 1)}B`;
  return `$${(v / 1e6).toFixed(0)}M`;
}

const REPORTED = [
  ["revenueGrowthTTMYoy", "Revenue growth, last 12 months vs the 12 before", v => pct(v, true)],
  ["revenueGrowth3Y", "Revenue growth a year, last 3 years", v => pct(v, true)],
  ["epsGrowthTTMYoy", "Earnings per share growth, last 12 months", v => pct(v, true)],
  ["grossMarginTTM", "Gross margin", v => pct(v)],
  ["operatingMarginTTM", "Operating margin", v => pct(v)],
  ["netProfitMarginTTM", "Net margin", v => pct(v)],
  ["roeTTM", "Return on equity", v => pct(v)],
  ["roiTTM", "Return on invested capital", v => pct(v)],
  ["totalDebt/totalEquityQuarterly", "Debt to equity", v => (finite(v) && v >= 0 ? `${v.toFixed(2)}×` : null)],
  ["currentRatioQuarterly", "Current ratio (current assets ÷ current liabilities)", v => times(v)],
];
const MARKET = [
  ["marketCapitalization", "Market value", money],
  ["peTTM", "Price / earnings, last 12 months", times],
  ["psTTM", "Price / sales", times],
  ["pfcfShareTTM", "Price / free cash flow", times],
  ["52WeekPriceReturnDaily", "Share price, past year", v => pct(v, true)],
  ["priceRelativeToS&P50052Week", "Against the S&P 500, past year", pts],
  ["dividendYieldIndicatedAnnual", "Dividend yield", v => (finite(v) && v > 0 ? pct(v) : null)],
];
const FACTOR_LABEL = { value: "value", growth: "growth", profitability: "profitability", health: "financial health", momentum: "momentum" };
const FACTOR_TITLE = { value: "Value", growth: "Growth", profitability: "Profitability", health: "Financial health", momentum: "Momentum" };
const GRADE_RANK = { "A+": 13, A: 12, "A-": 11, "B+": 10, B: 9, "B-": 8, "C+": 7, C: 6, "C-": 5, "D+": 4, D: 3, "D-": 2, F: 1 };

/* Pure: the summary from a peer row and a grade row (either may be null). */
function build(row, grade) {
  if (!row || !row.m) return null;
  const m = row.m;
  const pick = list => list.map(([k, label, fmt]) => ({ key: k, label, value: fmt(m[k]) })).filter(x => x.value);
  const reported = pick(REPORTED), market = pick(MARKET);
  if (reported.length < 3) return null;   // not enough to say anything useful
  const name = row.n || row.t;
  const factors = grade ? Object.keys(FACTOR_TITLE).filter(k => grade.grades && grade.grades[k]).map(k => ({
    key: k, title: FACTOR_TITLE[k], grade: grade.grades[k],
    percentile: finite(grade.percentiles && grade.percentiles[k]) ? Math.round(grade.percentiles[k]) : null,
  })) : [];
  const sentences = [];
  if (grade && finite(grade.score)) {
    const sorted = factors.slice().sort((a, b) => (GRADE_RANK[b.grade] || 0) - (GRADE_RANK[a.grade] || 0));
    let s = `${name} has a LensScore of ${grade.score.toFixed(1)} out of 10, graded against ${grade.groupName || "its sector"} peers`;
    if (grade.groupRank && grade.groupCount) s += ` (#${grade.groupRank} of ${grade.groupCount})`;
    if (sorted.length >= 2) s += `. It grades best on ${FACTOR_LABEL[sorted[0].key]} and weakest on ${FACTOR_LABEL[sorted.at(-1).key]}`;
    sentences.push(s + ".");
  }
  const by = Object.fromEntries(reported.map(r => [r.key, r.value]));
  const growth = m.revenueGrowthTTMYoy;
  if (finite(growth)) {
    let s = `Over the last twelve months its revenue ${growth >= 0 ? "grew" : "fell"} ${Math.abs(growth).toFixed(1)}% on the twelve before`;
    if (by.netProfitMarginTTM && finite(m.netProfitMarginTTM)) s += m.netProfitMarginTTM >= 0 ? `, and it kept ${by.netProfitMarginTTM} of it as net profit` : ", and it made a net loss";
    sentences.push(s + ".");
  }
  if (finite(m.peTTM) && m.peTTM > 0) {
    sentences.push(`At the latest close the shares trade at ${m.peTTM.toFixed(1)} times the last twelve months' earnings.`);
  } else if (finite(m.psTTM) && m.psTTM > 0) {
    sentences.push(`At the latest close the shares trade at ${m.psTTM.toFixed(1)} times the last twelve months' sales.`);
  }
  return {
    ticker: row.t, name, industry: row.i || null, sector: grade ? grade.sectorName : null,
    score: grade && finite(grade.score) ? grade.score : null, label: grade ? grade.label : null,
    groupName: grade ? grade.groupName : null, groupRank: grade ? grade.groupRank : null, groupCount: grade ? grade.groupCount : null,
    factors, reported, market, sentences,
    /* The plain numbers behind the sentences, for pages that calculate with
       them (the /welcome walkthrough). Millions for market value; percent. */
    raw: {
      marketCap: finite(m.marketCapitalization) ? m.marketCapitalization : null,
      netMargin: finite(m.netProfitMarginTTM) ? m.netProfitMarginTTM : null,
      revenueGrowth: finite(m.revenueGrowthTTMYoy) ? m.revenueGrowthTTMYoy : null,
      pe: finite(m.peTTM) && m.peTTM > 0 ? m.peTTM : null,
      ps: finite(m.psTTM) && m.psTTM > 0 ? m.psTTM : null,
    },
    asOf: row.at ? new Date(row.at).toISOString().slice(0, 10) : null,
  };
}

/* The summary for a ticker, or null when the company is not graded yet. */
async function forTicker(ticker) {
  const t = String(ticker || "").toUpperCase();
  try { await peers.load(); } catch (_) { /* memory only */ }
  const row = peers.get(t);
  let grade = null;
  try { grade = universeGrades.get(t); } catch (_) { grade = null; }
  return build(row, grade);
}

module.exports = { build, forTicker };
