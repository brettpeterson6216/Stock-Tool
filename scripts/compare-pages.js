/* Comparison pages at /vs/<slug>, built by scripts/build-blog.js.

   Rules:
   - Every fact about a competitor comes from that competitor's own website,
     read on the date in `checked`, and its source is listed on the page.
   - Say where the competitor is stronger. A comparison that only flatters
     ImpliedLens is an advert, and readers can tell.
   - ImpliedLens prices come from the product catalog through template tokens,
     so they cannot drift from the pricing page.
   - Re-check competitor prices before changing `checked`. */
"use strict";

const IL = {
  price: "{{PLAN_MONTHLY_PRICE}}/month or {{PLAN_ANNUAL_PRICE}}/year for Pro",
  free: "Free plan: {{FREE_DAILY_LIMIT}} company analyses a day; guests get {{GUEST_DAILY_LIMIT}}. All Academy lessons free with no account.",
  trial: "{{TRIAL_DAYS}}-day Pro trial ({{TRIAL_CARD_SHORT}})",
  coverage: "US-listed companies that file with the SEC, including foreign companies filing 20-F, 40-F and 6-K reports",
  data: "Financial statements from companies' SEC filings, each figure linked to its filing; prices from a licensed market-data provider",
  education: "20-lesson Academy with quizzes, a beginner's guide and articles, all free",
  valuation: "Projection Lab (what the price assumes, with editable bear, base and bull cases), discounted cash-flow model, LensScore peer grades",
};

module.exports = [
  {
    slug: "simply-wall-st",
    name: "Simply Wall St",
    checked: "2026-12-21",
    description: "An honest comparison of ImpliedLens and Simply Wall St: prices, free plans, market coverage, data sources and valuation tools, with where each one is stronger.",
    intro: "Simply Wall St is one of the best-known visual stock research apps, with millions of users and coverage of markets around the world. ImpliedLens is smaller and narrower: it focuses on US-listed companies and on reading their SEC filings and what their price assumes.",
    rows: [
      ["Price", "Premium $10.95/month billed annually ($131.40/year); Unlimited $21.50/month billed annually ($258/year)", IL.price],
      ["Free plan", "5 company or ETF reports a month, 1 portfolio with 10 holdings, 5 watchlists, limited screener results", IL.free],
      ["Trial", "7 days of Premium on sign-up, no card required", IL.trial],
      ["Coverage", "120,000+ stocks across 90+ markets, plus ETFs", IL.coverage],
      ["Data", "S&P Global data", IL.data],
      ["Portfolio tools", "Portfolio tracker with broker sync, transaction import and return analysis", "Watchlists; no broker sync yet"],
      ["Research", "Visual company reports, curated screeners and Community Narratives", IL.valuation],
    ],
    theyAreStronger: [
      "Far wider coverage: 90+ markets and ETFs, against ImpliedLens's US-listed companies.",
      "A full portfolio tracker with broker sync and detailed returns.",
      "Mobile apps on the App Store and Google Play, and a community feature (Narratives).",
      "A no-card free trial of its paid plan.",
    ],
    weAreDifferent: [
      "Every figure on the Financials tab links to the SEC filing it came from, and foreign companies' figures show the original currency and exchange rate used.",
      "The Projection Lab starts from the price and works backwards to the growth it requires, with every assumption editable, instead of giving a single fair-value number.",
      "A structured, free course from what a stock is to writing a testable thesis, linked to the tools.",
      "A lower price for Pro: {{PLAN_ANNUAL_PRICE}} a year.",
    ],
    choose: "Choose Simply Wall St if you invest outside the US, want ETFs covered, or mainly want to track a portfolio synced from your broker. Choose ImpliedLens if you invest in US-listed companies and want to learn to read the filings yourself and test what a price assumes.",
    sources: [
      ["Simply Wall St plans and pricing", "https://simplywall.st/plans"],
      ["Simply Wall St: understanding the subscription plan limits", "https://support.simplywall.st/hc/en-us/articles/10072135570063-Understanding-the-Subscription-Plan-Limits"],
    ],
  },
  {
    slug: "stock-analysis",
    name: "Stock Analysis",
    checked: "2026-12-21",
    description: "An honest comparison of ImpliedLens and StockAnalysis.com: prices, free access, coverage, financial history and valuation tools, with where each one is stronger.",
    intro: "StockAnalysis.com is a fast, data-dense site used by millions of investors each month, with deep financial history on a very large number of stocks and funds. ImpliedLens covers fewer companies and focuses on teaching you to read them: filings, peer grades and what the price assumes.",
    rows: [
      ["Price", "Pro $9.99/month or $79/year; Unlimited $16.58/month billed annually", IL.price],
      ["Free plan", "Free forever, no payment details needed; Pro removes limits and ads", IL.free],
      ["Trial", "No trial; a 60-day money-back guarantee", IL.trial],
      ["Coverage", "150,000+ stocks and funds worldwide", IL.coverage],
      ["Financial history", "10 to 40 years with Pro", "Several years from SEC filings, linked to each filing"],
      ["Extras", "Brokerage sync, alerts, analyst ratings, ETF holdings, downloads to Excel and Google Sheets, an AI analyst", "Screener, watchlists, compare, charts with indicators, CSV export"],
      ["Valuation", "Valuation data and analyst forecasts, filterable by top analysts", IL.valuation],
    ],
    theyAreStronger: [
      "Much broader coverage, including funds and full ETF holdings, and far longer financial history.",
      "Brokerage sync, alerts and analyst ratings.",
      "A free tier with no payment details, and a 60-day money-back guarantee.",
      "Mobile apps for iOS and Android.",
    ],
    weAreDifferent: [
      "Built around a method, not just data: LensScore grades each company against its peers, and the Projection Lab shows what growth today's price requires.",
      "A free course that takes beginners from their first stock to a written thesis, with each lesson linked to the tool it teaches.",
      "Foreign companies' 20-F and 6-K figures converted to US dollars and restated per ADS, with the form and exchange rate shown.",
      "A lower monthly and annual price for Pro.",
    ],
    choose: "Choose Stock Analysis if you want the widest data coverage and the longest history at a low price, and already know how to analyse a company. Choose ImpliedLens if you want a guided method: learn the concepts, grade a company against its peers and test what the price assumes.",
    sources: [
      ["Stock Analysis Pro: plans and pricing", "https://stockanalysis.com/pro/"],
      ["Stock Analysis Help Center: subscription tiers", "https://stockanalysis.com/help/faq/subscription-tiers/"],
    ],
  },
  {
    slug: "1000xstocks",
    name: "1000xStocks",
    checked: "2026-12-21",
    description: "An honest comparison of ImpliedLens and 1000xStocks: what each offers for stock research, projections and investing education, and how their pricing is published.",
    intro: "1000xStocks is a research and education platform founded by investor Jeremy Lefebvre. It combines stock data, projections, earnings calls and courses. ImpliedLens covers similar ground with a different emphasis: SEC filings, peer grades and a free course.",
    rows: [
      ["Price", "Not listed on its homepage", IL.price],
      ["Free access", "A free compound calculator, metric definitions and blog articles", IL.free],
      ["Research", "Charts, financials, metrics, earnings calls, SEC filings, stock comparison, AI reports", "Charts with indicators, financial statements linked to SEC filings, LensScore peer grades, screener, compare, watchlists"],
      ["Projections", "Build-your-own projections of a stock's value", IL.valuation],
      ["Education", "Basic and advanced education for members", IL.education],
      ["Community", "Built on its founder's private stock group", "None yet"],
    ],
    theyAreStronger: [
      "A founder with years of running a private stock group, and an established community of members.",
      "Earnings-call audio and summaries, and AI-written company reports.",
      "Education delivered by a person many investors already follow.",
    ],
    weAreDifferent: [
      "Published prices and a free plan you can use without talking to anyone.",
      "The whole Academy is free and open, with no account.",
      "Every figure traceable to the SEC filing it came from, including foreign companies' reports converted to US dollars.",
      "A peer-graded LensScore with its full method published.",
    ],
    choose: "Choose 1000xStocks if you already follow its founder and want his framework and community. Choose ImpliedLens if you want transparent pricing, a free course you can start today, and figures you can check against the filings yourself.",
    sources: [
      ["1000xStocks homepage", "https://1000xstocks.com/"],
      ["1000xStocks site summary (llms.txt)", "https://1000xstocks.com/llms.txt"],
    ],
  },
];
