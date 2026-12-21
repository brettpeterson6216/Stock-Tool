"use strict";

// Curated, high-interest company pages. Arbitrary /stock/:ticker routes still
// work, but only this reviewed set is indexable and included in the sitemap.
//
// Reviewed December 2026:
//   · companies only. ETFs file no company statements, so their pages had no
//     LensScore, financials or Projection Lab, only a price: thin pages that
//     diluted the site. They still render (and link onward); they are just
//     not offered to search engines.
//   · SQ became XYZ when Block changed its ticker.
//   · added the companies people search for most that the site now covers
//     fully, including foreign filers (20-F) read in US dollars.
const ACQUISITION_TICKERS = [
  "AAPL", "MSFT", "NVDA", "AMZN", "GOOGL", "META", "TSLA", "BRK.B", "JPM", "V",
  "MA", "AVGO", "LLY", "WMT", "XOM", "UNH", "COST", "ORCL", "HD", "PG",
  "NFLX", "JNJ", "ABBV", "BAC", "KO", "CRM", "AMD", "CVX", "MRK", "PEP",
  "TMO", "ADBE", "CSCO", "MCD", "ACN", "IBM", "GE", "CAT", "QCOM", "NOW",
  "INTU", "TXN", "AMAT", "DIS", "NKE", "UBER", "PLTR", "SHOP", "XYZ", "PYPL",
  "COIN", "ROKU", "SNAP", "BA", "GS", "MS", "C", "BLK", "SCHW", "SOFI",
  "RIVN", "LCID", "F", "GM", "TM", "NVO", "PFE", "BMY", "GILD", "ISRG",
  "ABT", "DHR", "LOW", "TGT", "SBUX", "CMG", "DE", "LMT", "RTX", "NOC",
  "UPS", "FDX",
  // Added December 2026
  "TSM", "ASML", "ARM", "BABA", "MU", "INTC", "DELL", "ANET", "SMCI", "CRWD",
  "PANW", "SNOW", "NET", "DDOG", "APP", "HOOD", "RDDT", "ABNB", "DASH", "MELI",
  "SPOT", "NU", "PDD", "MSTR", "VRT", "CEG", "VST", "NEE", "T", "VZ",
  "TMUS", "PM", "CVS", "AXP", "WFC", "HIMS",
];

const ACQUISITION_TICKER_SET = new Set(ACQUISITION_TICKERS);

function buildSitemapXml(baseUrl = "https://impliedlens.com") {
  const root = String(baseUrl || "https://impliedlens.com").replace(/\/$/, "");
  const staticPages = [
    ["", "daily", "1.0"],
    ["/about", "monthly", "0.7"],
    ["/support", "monthly", "0.5"],
    ["/blog", "weekly", "0.6"],
    ["/privacy", "yearly", "0.3"],
    ["/terms", "yearly", "0.3"],
    ["/data-sources", "monthly", "0.5"],
    ["/research-process", "monthly", "0.7"],
    ["/compound-calculator", "monthly", "0.7"],
    ["/lens-score", "weekly", "0.8"],
    ["/pricing", "monthly", "0.8"],
    ["/learn", "weekly", "0.9"],
    ["/start-investing", "monthly", "0.9"],
    ["/methodology", "weekly", "0.7"],
    ["/research", "daily", "0.9"],
    ["/screener", "daily", "0.7"],
    ["/compare", "weekly", "0.6"],
  ];
  /* Every lesson gets its own entry. They were unreachable to a crawler
     entirely before this — the whole teaching content of the site lived behind
     a query string inside the app. */
  const { lessons } = require("../public/lessons-data.js");
  for (const lesson of lessons) staticPages.push([`/learn/${lesson.slug}`, "monthly", "0.7"]);
  for (const article of require("../scripts/blog-articles")) staticPages.push([`/blog/${article.slug}`, "monthly", "0.7"]);
  for (const c of require("../scripts/compare-pages")) staticPages.push([`/vs/${c.slug}`, "monthly", "0.6"]);
  const entries = [
    ...staticPages.map(([pagePath, changefreq, priority]) => ({ loc: root + pagePath, changefreq, priority })),
    ...ACQUISITION_TICKERS.map(ticker => ({
      loc: `${root}/stock/${ticker}`,
      changefreq: "daily",
      priority: "0.8",
    })),
    /* One URL per company. /stock/T is the written page a search engine or an
       AI assistant can read without running a script; /research/T, the app,
       names it as its canonical (server.js), so the two never compete. */
  ];

  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${entries.map(entry => `  <url>
    <loc>${entry.loc}</loc>
    <changefreq>${entry.changefreq}</changefreq>
    <priority>${entry.priority}</priority>
  </url>`).join("\n")}
</urlset>
`;
}

function relatedTickers(ticker, count = 10) {
  const clean = String(ticker || "").toUpperCase();
  const candidates = ACQUISITION_TICKERS.filter(item => item !== clean);
  const start = Math.max(0, ACQUISITION_TICKERS.indexOf(clean));
  return [...candidates.slice(start, start + count), ...candidates].slice(0, count);
}

module.exports = {
  ACQUISITION_TICKERS,
  ACQUISITION_TICKER_SET,
  buildSitemapXml,
  relatedTickers,
};
