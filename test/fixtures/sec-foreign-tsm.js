"use strict";
/* TSMC as SEC EDGAR serves it in November 2026 (real figures, trimmed):
   companyfacts with FY2023-24 from the April 2025 20-F and nothing but the
   cover page of the April 2026 one, that filing's XBRL instance, and its
   filing index. Plus a flat made-up NT$ rate series so results are exact.
   Used by test/sec-foreign.test.js and the page QA scripts. */
/* A daily series, one flat rate per calendar year, weekdays only. */
function flatSeries(byYear) {
  const days = [], perUsd = [];
  for (let t = Date.parse("2021-01-01"); t <= Date.parse("2026-11-20"); t += 864e5) {
    const d = new Date(t);
    if (d.getUTCDay() === 0 || d.getUTCDay() === 6) continue;
    const y = d.getUTCFullYear();
    if (byYear[y] == null) continue;
    days.push(d.toISOString().slice(0, 10)); perUsd.push(byYear[y]);
  }
  return { days, perUsd };
}
const TWD = flatSeries({ 2021: 28, 2022: 29.8, 2023: 31.2, 2024: 32.1, 2025: 31, 2026: 30.5 });

const A24 = "0001193125-25-083423", A26 = "0001628280-26-025362";
const f = (start, end, val, form, filed, accn) => ({ ...(start ? { start } : {}), end, val, form, filed, accn });
/* TSMC's companyfacts as the API serves it in November 2026: nothing from
   the April 2026 20-F except its cover page. */
function tsmFacts() {
  return {
    cik: 1046179, entityName: "Taiwan Semiconductor Manufacturing Company Limited",
    facts: {
      dei: { EntityCommonStockSharesOutstanding: { units: { shares: [f(null, "2024-12-31", 25932733242, "20-F", "2025-04-17", A24), f(null, "2025-12-31", 25932524521, "20-F", "2026-04-16", A26)] } } },
      "ifrs-full": {
        Revenue: { units: {
          TWD: [f("2023-01-01", "2023-12-31", 2161735800000, "20-F", "2025-04-17", A24), f("2024-01-01", "2024-12-31", 2894307700000, "20-F", "2025-04-17", A24)],
          USD: [f("2024-01-01", "2024-12-31", 88268000000, "20-F", "2025-04-17", A24)],
        } },
        ProfitLossAttributableToOwnersOfParent: { units: {
          TWD: [f("2023-01-01", "2023-12-31", 851740000000, "20-F", "2025-04-17", A24), f("2024-01-01", "2024-12-31", 1158380200000, "20-F", "2025-04-17", A24)],
          USD: [f("2024-01-01", "2024-12-31", 35327200000, "20-F", "2025-04-17", A24)],
        } },
        DilutedEarningsLossPerShare: { units: {
          "TWD/shares": [f("2023-01-01", "2023-12-31", 32.85, "20-F", "2025-04-17", A24), f("2024-01-01", "2024-12-31", 44.67, "20-F", "2025-04-17", A24)],
          "USD/shares": [f("2024-01-01", "2024-12-31", 1.36, "20-F", "2025-04-17", A24)],
        } },
        AdjustedWeightedAverageShares: { units: { shares: [f("2023-01-01", "2023-12-31", 25929300000, "20-F", "2025-04-17", A24), f("2024-01-01", "2024-12-31", 25929700000, "20-F", "2025-04-17", A24)] } },
        Assets: { units: { TWD: [f(null, "2024-12-31", 6691764700000, "20-F", "2025-04-17", A24)], USD: [f(null, "2024-12-31", 204079400000, "20-F", "2025-04-17", A24)] } },
        EquityAttributableToOwnersOfParent: { units: { TWD: [f(null, "2024-12-31", 4244266500000, "20-F", "2025-04-17", A24)] } },
        Borrowings: { units: { TWD: [f(null, "2024-12-31", 1000, "20-F", "2025-04-17", A24)], EUR: [f(null, "2024-12-31", 30, "20-F", "2025-04-17", A24)] } },
      },
    },
  };
}
/* The FY2025 figures as tagged in the 20-F's XBRL instance (trimmed). */
const TSM_INSTANCE = `<?xml version="1.0" encoding="utf-8"?>
<xbrl xmlns="http://www.xbrl.org/2003/instance" xmlns:ifrs-full="https://xbrl.ifrs.org/taxonomy/2025-03-27/ifrs-full" xmlns:dei="http://xbrl.sec.gov/dei/2025">
  <context id="c-1"><entity><identifier scheme="http://www.sec.gov/CIK">0001046179</identifier></entity><period><startDate>2025-01-01</startDate><endDate>2025-12-31</endDate></period></context>
  <context id="c-2"><entity><identifier scheme="http://www.sec.gov/CIK">0001046179</identifier><segment><xbrldi:explicitMember dimension="ifrs-full:SegmentsAxis">tsm:WaferMember</xbrldi:explicitMember></segment></entity><period><startDate>2025-01-01</startDate><endDate>2025-12-31</endDate></period></context>
  <context id="c-3"><entity><identifier scheme="http://www.sec.gov/CIK">0001046179</identifier></entity><period><instant>2025-12-31</instant></period></context>
  <context id="c-6"><entity><identifier scheme="http://www.sec.gov/CIK">0001046179</identifier></entity><period><startDate>2024-01-01</startDate><endDate>2024-12-31</endDate></period></context>
  <unit id="twd"><measure>iso4217:TWD</measure></unit>
  <unit id="usd"><measure>iso4217:USD</measure></unit>
  <unit id="shares"><measure>xbrli:shares</measure></unit>
  <unit id="twdPerShare"><divide><unitNumerator><measure>iso4217:TWD</measure></unitNumerator><unitDenominator><measure>xbrli:shares</measure></unitDenominator></divide></unit>
  <ifrs-full:RevenueFromContractsWithCustomers contextRef="c-1" decimals="-5" id="f-232" unitRef="twd">3809054300000</ifrs-full:RevenueFromContractsWithCustomers>
  <ifrs-full:RevenueFromContractsWithCustomers contextRef="c-1" decimals="-5" id="f-233" unitRef="usd">121423500000</ifrs-full:RevenueFromContractsWithCustomers>
  <ifrs-full:RevenueFromContractsWithCustomers contextRef="c-2" decimals="-5" id="f-234" unitRef="twd">3500000000000</ifrs-full:RevenueFromContractsWithCustomers>
  <ifrs-full:RevenueFromContractsWithCustomers contextRef="c-6" decimals="-5" id="f-231" unitRef="twd">2894307700000</ifrs-full:RevenueFromContractsWithCustomers>
  <ifrs-full:ProfitLossAttributableToOwnersOfParent contextRef="c-1" decimals="-5" unitRef="twd">1697604000000</ifrs-full:ProfitLossAttributableToOwnersOfParent>
  <ifrs-full:DilutedEarningsLossPerShare contextRef="c-1" decimals="2" unitRef="twdPerShare">65.47</ifrs-full:DilutedEarningsLossPerShare>
  <ifrs-full:DilutedEarningsLossPerShare contextRef="c-1" decimals="2" unitRef="twdPerShare">65.47</ifrs-full:DilutedEarningsLossPerShare>
  <ifrs-full:AdjustedWeightedAverageShares contextRef="c-1" decimals="-5" unitRef="shares">25930600000</ifrs-full:AdjustedWeightedAverageShares>
  <ifrs-full:CashFlowsFromUsedInOperatingActivities contextRef="c-1" decimals="-5" unitRef="twd">2274975600000</ifrs-full:CashFlowsFromUsedInOperatingActivities>
  <ifrs-full:PurchaseOfPropertyPlantAndEquipmentClassifiedAsInvestingActivities contextRef="c-1" decimals="-5" unitRef="twd">1272410500000</ifrs-full:PurchaseOfPropertyPlantAndEquipmentClassifiedAsInvestingActivities>
  <ifrs-full:Assets contextRef="c-3" decimals="-5" unitRef="twd">7932842500000</ifrs-full:Assets>
  <ifrs-full:EquityAttributableToOwnersOfParent contextRef="c-3" decimals="-5" unitRef="twd">5355038700000</ifrs-full:EquityAttributableToOwnersOfParent>
  <ifrs-full:DescriptionOfAccountingPolicy contextRef="c-1">Text, not a number</ifrs-full:DescriptionOfAccountingPolicy>
</xbrl>`;
const TSM_SUB = { filings: { recent: {
  form: ["6-K", "20-F", "6-K", "20-F"], filingDate: ["2026-11-10", "2026-04-16", "2026-03-10", "2025-04-17"],
  accessionNumber: ["0001046179-26-000077", A26, "0001046179-26-000020", A24], isXBRL: [0, 1, 0, 1], primaryDocument: ["a.htm", "tsm-20251231.htm", "b.htm", "tsm-20241231.htm"],
} } };


module.exports = { flatSeries, TWD, A24, A26, tsmFacts, TSM_INSTANCE, TSM_SUB };
