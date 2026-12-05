"use strict";
/* Foreign filers (lib/sec-foreign.js, lib/fx-rates.js): figures reported in
   another currency on Form 20-F / 6-K, converted to US dollars per US-listed
   share. The TSMC figures are the real ones from its 20-F filings (FY2024
   from companyfacts, FY2025 from the April 2026 filing's XBRL instance);
   exchange rates are flat made-up series so the expected values are exact. */
process.env.NODE_ENV = "test";
const test = require("node:test");
const assert = require("node:assert/strict");
const fx = require("../lib/fx-rates");
const foreign = require("../lib/sec-foreign");
const { buildQuarterlyHistory, annualHistory } = require("../lib/fundamentals-history");
const sec = require("../lib/sec-fundamentals");
const { buildReleases } = require("../lib/sec-earnings");

const near = (a, b, rel = 1e-9, msg = "") => assert.ok(Math.abs(a - b) <= Math.abs(b) * rel, `${msg} ${a} ≈ ${b}`);

const { flatSeries, TWD, A24, A26, tsmFacts, TSM_INSTANCE, TSM_SUB } = require("./fixtures/sec-foreign-tsm");
const f = (start, end, val, form, filed, accn) => ({ ...(start ? { start } : {}), end, val, form, filed, accn });

test("FRED series: parsed per US dollar either way it is quoted, holidays skipped", () => {
  const twd = fx.parseSeries("observation_date,DEXTAUS\n2025-12-30,31.40\n2025-12-31,.\n2026-01-02,31.50\n");
  assert.deepEqual(twd.days, ["2025-12-30", "2026-01-02"]);
  assert.deepEqual(twd.perUsd, [31.4, 31.5]);
  const eur = fx.parseSeries("observation_date,DEXUSEU\n2025-12-31,1.25\n", true);
  near(eur.perUsd[0], 0.8, 1e-12, "dollars per euro inverted to euros per dollar");
  near(fx.rateOn(twd, "2025-12-31"), 31.4, 0, "a holiday uses the business day before");
  assert.equal(fx.rateOn(twd, "2026-03-01"), null, "no rate older than ten days");
  near(fx.rateAverage(TWD, "2025-01-01", "2025-12-31"), 31);
  assert.equal(fx.rateAverage(twd, "2025-01-01", "2025-12-31"), null, "two days are not a year's average");
});

test("profile: TSMC reports in New Taiwan dollars on Form 20-F, one ADS = five shares", () => {
  const p = foreign.profile(tsmFacts(), "TSM");
  assert.equal(p.currency, "TWD");
  assert.equal(p.foreign, true);
  assert.equal(p.annualForm, "20-F");
  assert.equal(p.adsRatio, 5);
  assert.equal(p.adsRatioConfirmed, true);
  const us = foreign.profile({ facts: { "us-gaap": { Assets: { units: { USD: [f(null, "2025-12-31", 1, "10-K", "2026-02-01", "x")] } } } } }, "AAPL");
  assert.deepEqual([us.currency, us.foreign, us.annualForm, us.adsRatio], ["USD", false, "10-K", 1]);
});

test("normalize: every figure in US dollars per ADS, with the original value and rate kept", () => {
  const n = foreign.normalize(tsmFacts(), { ticker: "TSM", rates: TWD });
  const ifrs = n.facts["ifrs-full"];
  const rev24 = ifrs.Revenue.units.USD.find(x => x.end === "2024-12-31");
  near(rev24.val, 2894307700000 / 32.1, 1e-12, "2024 revenue at the 2024 average rate");
  assert.equal(rev24.orig, 2894307700000);
  assert.equal(rev24.cur, "TWD");
  assert.equal(rev24.rateKind, "average");
  assert.equal(ifrs.Revenue.units.USD.length, 2, "the convenience-translation USD figure is dropped");
  assert.equal(ifrs.Revenue.units.TWD, undefined);
  const eps24 = ifrs.DilutedEarningsLossPerShare.units["USD/shares"].find(x => x.end === "2024-12-31");
  near(eps24.val, 44.67 * 5 / 32.1, 1e-12, "EPS per ADS = per share x 5, in dollars");
  near(ifrs.AdjustedWeightedAverageShares.units.shares.at(-1).val, 25929700000 / 5, 1e-12, "share count in ADS");
  near(n.facts.dei.EntityCommonStockSharesOutstanding.units.shares.at(-1).val, 25932524521 / 5, 1e-12);
  const assets = ifrs.Assets.units.USD[0];
  assert.equal(assets.rateKind, "end");
  near(assets.val, 6691764700000 / 32.1, 1e-12);
  assert.deepEqual(Object.keys(ifrs.Borrowings.units), ["USD"], "a euro breakdown is left out, not mixed in");
  assert.equal(n.basis.converted, true);
  assert.equal(n.basis.symbol, "NT$");
  assert.equal(n.basis.fxSeries, "DEXTAUS");
});

test("normalize: without a rate nothing in the foreign currency is kept; a US filer is untouched", () => {
  const n = foreign.normalize(tsmFacts(), { ticker: "TSM", rates: null });
  assert.equal(n.facts["ifrs-full"].Revenue, undefined, "no convenience figure passed off as the series");
  assert.equal(n.basis.converted, false);
  const us = { facts: { "us-gaap": { Revenues: { units: { USD: [f("2025-01-01", "2025-12-31", 100, "10-K", "2026-02-01", "x")] } } } } };
  const out = foreign.normalize(us, { ticker: "AAPL" });
  assert.equal(out.facts, us.facts);
  assert.equal(out.basis.foreign, false);
  const ils = { facts: { "ifrs-full": { Revenue: { units: { ILS: [f("2025-01-01", "2025-12-31", 100, "20-F", "2026-03-01", "y")] } } } } };
  assert.equal(foreign.normalize(ils, { ticker: "TEVA" }).basis.unsupported, true, "no H.10 rate for shekels");
});

test("XBRL instance: plain numeric facts only, by period and unit, duplicates once", () => {
  const p = foreign.parseInstance(TSM_INSTANCE);
  const rev = p["ifrs-full"].RevenueFromContractsWithCustomers;
  assert.deepEqual(rev.TWD.map(x => x.end), ["2025-12-31", "2024-12-31"], "the wafer-segment fact is skipped");
  assert.equal(rev.USD[0].val, 121423500000);
  assert.equal(p["ifrs-full"].DilutedEarningsLossPerShare["TWD/shares"].length, 1);
  assert.deepEqual(p["ifrs-full"].Assets.TWD[0], { start: null, end: "2025-12-31", val: 7932842500000 });
  assert.equal(p["ifrs-full"].DescriptionOfAccountingPolicy, undefined);
});

test("catching up: the 20-F companyfacts lacks is read from its instance and becomes the latest year", () => {
  const facts = tsmFacts();
  const todo = foreign.missingFilings(facts, TSM_SUB, { now: Date.parse("2026-11-24") });
  assert.deepEqual(todo.map(x => x.accn), [A26], "only XBRL filings it lacks (the 6-Ks have none)");
  const merged = foreign.mergeFilings(facts, [{ ...todo[0], facts: foreign.parseInstance(TSM_INSTANCE) }]);
  assert.equal(facts.facts["ifrs-full"].RevenueFromContractsWithCustomers, undefined, "the cached original is not changed");
  const n = foreign.normalize(merged, { ticker: "TSM", rates: TWD });
  assert.equal(buildQuarterlyHistory(n).length, 0, "no tagged quarters");
  const years = annualHistory(n);
  assert.deepEqual(years.map(y => y.label), ["FY2023", "FY2024", "FY2025"]);
  const fy = years.at(-1);
  near(fy.revenue, 3809054300000 / 31, 1e-12);
  near(fy.eps, 65.47 * 5 / 31, 1e-12);
  near(fy.freeCashFlow, (2274975600000 - 1272410500000) / 31, 1e-12);
  assert.deepEqual([fy.src.form, fy.src.accn, fy.src.currency], ["20-F", A26, "TWD"]);
  near(fy.src.rate, 31, 1e-12);
  near(fy.src.orig, 3809054300000, 0);

  const snap = sec.snapshotFromFacts(n);
  assert.equal(snap.basis, "annual");
  assert.equal(snap.period.label, "FY2025");
  near(snap.ttm.revenue, 3809054300000 / 31, 1e-12);
  near(snap.prevTtm.revenue, 2894307700000 / 32.1, 1e-12);
  near(snap.sharesOutstanding, 25932524521 / 5, 1e-12);
  near(snap.equity, 5355038700000 / 31, 1e-12, "balance sheet at the year-end rate");
  assert.equal(snap.reporting.currency, "TWD");
  assert.equal(snap.asOf, "2026-04-16", "dated by the filing its figures came from");
  assert.equal(sec.snapshotFromFacts(foreign.normalize(tsmFacts(), { ticker: "TSM", rates: TWD })).asOf, "2025-04-17",
    "a cover page alone does not make the snapshot current, so it is rebuilt until the statements are in");
  const m = sec.metricsFrom(snap, { price: 300, ticker: "TSM" });
  near(m.peTTM, 300 / (65.47 * 5 / 31), 1e-9, "P/E on the ADS price and per-ADS earnings");
  near(m.revenueGrowthTTMYoy, ((3809054300000 / 31) / (2894307700000 / 32.1) - 1) * 100, 1e-9);
  near(m.marketCapitalization, 300 * 25932524521 / 5 / 1e6, 1e-9);
});

test("6-K quarters in XBRL (Arm): quarters from 6-Ks, Q4 from the 20-F, each naming its filing", () => {
  const Q = (s, e, v, form, filed) => f(s, e, v, form, filed, form + filed);
  const facts = { facts: { "us-gaap": {
    Revenues: { units: { USD: [
      Q("2024-04-01", "2024-06-30", 939, "6-K", "2024-07-31"), Q("2024-07-01", "2024-09-30", 844, "6-K", "2024-11-06"),
      Q("2024-10-01", "2024-12-31", 983, "6-K", "2025-02-05"), Q("2024-04-01", "2025-03-31", 4007, "20-F", "2025-05-28"),
      Q("2025-04-01", "2025-06-30", 1053, "6-K", "2025-07-30"),
    ] } },
    NetIncomeLoss: { units: { USD: [
      Q("2024-04-01", "2024-06-30", 223, "6-K", "2024-07-31"), Q("2024-07-01", "2024-09-30", 107, "6-K", "2024-11-06"),
      Q("2024-10-01", "2024-12-31", 252, "6-K", "2025-02-05"), Q("2024-04-01", "2025-03-31", 792, "20-F", "2025-05-28"),
      Q("2025-04-01", "2025-06-30", 130, "6-K", "2025-07-30"),
    ] } },
  } } };
  const n = foreign.normalize(facts, { ticker: "ARM" });
  const q = buildQuarterlyHistory(n);
  assert.deepEqual(q.map(x => x.revenue), [939, 844, 983, 4007 - 939 - 844 - 983, 1053]);
  assert.equal(q[3].src.form, "20-F");
  assert.equal(q[3].src.derived, true);
  assert.equal(q[4].src.form, "6-K");
  assert.equal(n.basis.currency, "USD");
  assert.equal(n.basis.interimForm, null, "a 6-K more than 15 months old is not a current interim report");
});

test("6-K results releases: the first 6-K on a quarter's figures, not monthly sales or notices", () => {
  /* TSMC's 6-Ks in autumn 2026, as EDGAR lists them (newest first). */
  const filings = [
    { form: "6-K", filingDate: "2026-11-13", reportDate: "2026-09-30", accession: "fs" },
    { form: "6-K", filingDate: "2026-11-10", reportDate: "2026-10-31", accession: "monthly-sales" },
    { form: "6-K", filingDate: "2026-11-10", reportDate: "2026-11-10", accession: "board" },
    { form: "6-K", filingDate: "2026-10-22", reportDate: "2026-09-30", accession: "month-end" },
    { form: "6-K", filingDate: "2026-10-15", reportDate: "2026-09-30", accession: "q3-results" },
    { form: "8-K", filingDate: "2026-07-01", reportDate: "2026-06-30", accession: "c", items: "2.02,9.01" },
  ];
  const r = buildReleases({ cik: "1", filings, quarters: [] });
  assert.deepEqual(r.map(x => [x.id, x.form]), [["q3-results", "6-K"], ["c", "8-K"]]);
  assert.equal(r[0].title, "Q3 2026 results");
  assert.equal(r[0].pending, false);
  /* ASML's 52-week quarter ends on 27 September. */
  const asml = buildReleases({ cik: "1", filings: [{ form: "6-K", filingDate: "2026-10-14", reportDate: "2026-09-27", accession: "a" }], quarters: [] });
  assert.equal(asml[0].title, "Q3 2026 results");
});

test("prepare: converts with the injected rate series and never throws", async () => {
  fx._inject("TWD", TWD);
  const out = await foreign.prepare(tsmFacts(), { ticker: "TSM" });
  assert.equal(out.basis.converted, true);
  near(out.facts["ifrs-full"].Revenue.units.USD.at(-1).val, 2894307700000 / 32.1, 1e-12);
  assert.equal(await foreign.prepare(null, { ticker: "X" }), null);
  fx._clear();
});
