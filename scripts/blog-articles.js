/* The articles behind /blog. Each one gets its own page at /blog/<slug>,
   built by scripts/build-blog.js. Bodies are hand-written HTML.

   Rules for anything added here:
   - Teach one question a real beginner would type into a search box.
   - Every number is either arithmetic shown on the page or a cited source.
   - No buy or sell calls, no price targets, no promised returns.
   - Link the Academy lessons that go deeper and the one tool that applies. */
"use strict";

module.exports = [
  {
    slug: "what-does-priced-in-mean",
    title: "What does \"priced in\" mean? How to read what a stock price assumes",
    description: "Every share price carries a forecast. Here is how to work backwards from the price to the growth it needs, with the arithmetic shown step by step.",
    published: "2026-12-21",
    minutes: 7,
    lessons: ["priced-in", "valuation-multiples", "dcf-basics"],
    tool: ["/research/AAPL/projection", "Try it in the Projection Lab"],
    body: `
<p class="lxl-lede">When people say good news is "priced in", they mean the share price already reflects it. That sounds vague, but it can be made precise: you can work backwards from today's price to the growth a company needs to deliver for you to earn a return you would be happy with.</p>
<h2>Start from the return you want</h2>
<p>Take a made-up company with $10 billion of revenue, a 20% net profit margin ($2 billion of profit) and a market value of $100 billion. Its price-to-earnings ratio is 50.</p>
<p>Say you want to earn 10% a year for five years. Ignoring dividends, buybacks and new shares, the company's market value has to grow to about $161 billion ($100 billion × 1.1<sup>5</sup>).</p>
<h2>Then ask what the business must earn</h2>
<p>Nobody knows what multiple the market will pay in five years, so pick a sober one. If the stock trades at 20 times earnings by then, $161 billion of market value needs about $8.05 billion of profit. At the same 20% margin, that is roughly $40 billion of revenue.</p>
<p>Going from $10 billion to $40 billion in five years means revenue growing about 32% a year, every year. That is what the price assumes, under those inputs.</p>
<p class="learn-formula"><code>Required growth = (Future revenue ÷ Today's revenue)^(1 ÷ years) − 1</code></p>
<h2>Why this is more useful than a price target</h2>
<ul>
<li>It turns an opinion ("this stock is expensive") into a question you can check ("has this company ever grown 32% a year for five years?").</li>
<li>It shows which assumption matters most. Change the exit multiple from 20 to 30 and the required growth falls to about 22%. Most of the debate about a stock is really a debate about that one number.</li>
<li>It works for companies with no profits yet, if you swap profit for revenue and a sales multiple.</li>
</ul>
<h2>Where it goes wrong</h2>
<p class="learn-warning">The answer is only as good as the inputs. A margin the company has never reached, or an exit multiple borrowed from a bubble, can make any price look reasonable. Use margins and multiples the company and its peers have actually reported.</p>
<p>Two other things to remember: share buybacks raise earnings per share without raising total profit, and new shares issued to employees do the opposite. Over five years either can move the answer by several percentage points.</p>
<h2>How ImpliedLens helps</h2>
<p>The Projection Lab runs this calculation on real companies, starting from their reported revenue, margins and share count. Every input is yours to change, and the result is labelled as a scenario built from your assumptions, not a forecast.</p>`,
  },
  {
    slug: "how-to-read-a-10-k",
    title: "How to read a 10-K: the five parts worth your time",
    description: "A 10-K can run past 100 pages. A beginner's guide to the five sections that matter most, what to look for in each, and when the report is due.",
    published: "2026-12-21",
    minutes: 8,
    lessons: ["income-statement", "balance-sheet", "cash-flow", "financials"],
    tool: ["/research/AAPL/financials", "Open a company's financial statements"],
    body: `
<p class="lxl-lede">A 10-K is the annual report every US public company files with the Securities and Exchange Commission. It is long, legally careful and the single best source on a business, because it is the one document management can be held responsible for. You do not need to read all of it.</p>
<h2>When it arrives</h2>
<p>The largest companies must file their 10-K within 60 days of the end of their fiscal year; smaller ones get 75 or 90 days. Interim results come in shorter reports during the year (Form 10-Q today). Everything is free on the SEC's EDGAR website.</p>
<h2>1. Business (Item 1)</h2>
<p>What the company sells, to whom, and how it makes money. Read it first and try to explain the business in two sentences. If you cannot, stop here: every number later on will be hard to judge.</p>
<h2>2. Risk factors (Item 1A)</h2>
<p>A long list of what could go wrong. Much of it is boilerplate, so the useful trick is to compare it with last year's: new risks, and risks that moved to the top, are what management is worried about now.</p>
<h2>3. Management's discussion and analysis (Item 7)</h2>
<p>Management explains the year in its own words: why revenue and margins moved, what it spent cash on, and how much debt is coming due. Look for explanations that are specific ("prices rose 4%, volumes fell 2%") rather than vague ("strong execution").</p>
<h2>4. Financial statements (Item 8)</h2>
<p>The income statement, balance sheet and cash-flow statement, audited by an independent accountant. Read them in that order, and compare at least three years side by side: one year on its own tells you very little.</p>
<h2>5. The notes</h2>
<p>The notes behind the statements are where the detail lives: how revenue is recognised, what the debt costs and when it matures, how much is paid in shares, and anything unusual in the year. When a number surprises you, the explanation is usually in a note.</p>
<h2>Where people go wrong</h2>
<p class="learn-warning">Do not stop at "adjusted" figures in the press release. Companies choose what to adjust for; the audited figures in the 10-K are the ones that follow the accounting rules. Read both, and know which is which.</p>
<h2>How ImpliedLens helps</h2>
<p>The Financials tab lays out the income statement, balance sheet and cash-flow statement from a company's own filings, several years side by side, and each column links to the filing it came from, so you can always check the source.</p>`,
  },
  {
    slug: "pe-ratio-explained",
    title: "The P/E ratio explained: what it tells you, and when it misleads",
    description: "Price-to-earnings is the most quoted number in investing. What it actually measures, how to compare it fairly, and four situations where it points the wrong way.",
    published: "2026-12-21",
    minutes: 6,
    lessons: ["valuation-multiples", "quality-ratios"],
    tool: ["/screener", "Compare P/E ratios in the screener"],
    body: `
<p class="lxl-lede">The price-to-earnings ratio divides a company's share price by its earnings per share. A P/E of 20 means you are paying $20 for every $1 of annual profit. It is a quick way to see how much optimism is in a price, as long as you know its blind spots.</p>
<p class="learn-formula"><code>P/E = Share price ÷ Earnings per share = Market value ÷ Net income</code></p>
<h2>Turn it upside down</h2>
<p>Flip the ratio and you get the earnings yield: a P/E of 20 is a 5% earnings yield, a P/E of 50 is 2%. That makes it easier to compare with a bond or a savings rate. A low earnings yield is only worth accepting if you expect profits to grow fast.</p>
<h2>Trailing or forward?</h2>
<p>A trailing P/E uses the last twelve months of reported earnings. A forward P/E uses an estimate of next year's. Trailing figures are facts; forward figures are someone's forecast. Know which one you are looking at.</p>
<h2>Compare like with like</h2>
<p>A P/E means little on its own. Compare it with the company's own history and with similar businesses: a P/E of 25 can be cheap for a fast-growing software company and expensive for a slow-growing utility.</p>
<h2>Four times it misleads</h2>
<ul>
<li><strong>Cyclical companies.</strong> Steelmakers, chipmakers and carmakers often look cheapest at the top of their cycle, when profits are briefly at a peak, and most expensive at the bottom.</li>
<li><strong>One-off items.</strong> A large gain or write-down in one year can push earnings, and the P/E, far from the normal level.</li>
<li><strong>Losses.</strong> When earnings are negative the P/E has no meaning. Use a sales multiple or cash flow instead.</li>
<li><strong>Debt.</strong> P/E looks only at shareholders' slice. Two companies with the same P/E can carry very different debts; enterprise-value multiples such as EV/EBITDA account for that.</li>
</ul>
<h2>Where people go wrong</h2>
<p class="learn-warning">A low P/E is not a bargain signal on its own. The market often prices a company cheaply because it expects earnings to fall. Ask what has to happen for today's earnings to hold.</p>
<h2>How ImpliedLens helps</h2>
<p>Every company page shows its trailing P/E with its growth and margins, and charts its P/E against its own history. The screener lets you compare P/E across many companies at once.</p>`,
  },
  {
    slug: "index-fund-or-individual-stocks",
    title: "Index fund or individual stocks? An honest way to decide",
    description: "Why most beginners are better served by a low-cost index fund first, when picking individual stocks can make sense, and how to keep score fairly if you do.",
    published: "2026-12-21",
    minutes: 6,
    lessons: ["index-funds-first", "risk-and-sizing", "portfolio-process"],
    tool: ["/compound-calculator", "Open the compound calculator"],
    body: `
<p class="lxl-lede">This is a stock research site, so you might expect us to say pick stocks. For most people starting out, the better first step is a low-cost index fund. Here is why, and how to think about picking stocks alongside one.</p>
<h2>What an index fund does</h2>
<p>An index fund buys every company in an index, such as the S&amp;P 500, in proportion to its size. You get hundreds of businesses in one purchase, and broad index funds commonly charge well under a tenth of a percent a year.</p>
<h2>Why it is hard to beat</h2>
<p>Professional fund managers have research teams and decades of experience, and still most fail to beat the index over long periods. S&amp;P Dow Jones Indices has tracked this for more than twenty years in its <a href="https://www.spglobal.com/spdji/en/research-insights/spiva/" rel="noopener">SPIVA reports</a>, and the result has been consistent: over ten and fifteen years, a large majority of actively managed US large-cap funds trail the S&amp;P 500. Costs and taxes are a big part of the reason.</p>
<h2>When picking stocks can make sense</h2>
<ul>
<li>You enjoy the research and will do it properly: read the filings, write down why you own each company, and check it every quarter.</li>
<li>You keep it to a portion of your money, so that a few mistakes cannot derail your plans.</li>
<li>You measure yourself against the index fund you could have bought instead, after costs.</li>
</ul>
<h2>A common way to combine them</h2>
<p>Many investors hold an index fund as the core and pick a handful of individual stocks with a smaller share. How much goes where depends on your situation, and is worth discussing with a qualified adviser if you are unsure.</p>
<h2>Where people go wrong</h2>
<p class="learn-warning">Remembering your winners and forgetting your losers. Keep a simple record of every purchase and sale, and compare the whole record with the index once a year. It is the only honest scorecard.</p>
<h2>How ImpliedLens helps</h2>
<p>The compound calculator shows how regular contributions grow at a rate you choose. If you do pick stocks, the Academy's lessons on position sizing and portfolio routines cover how to keep risk in proportion.</p>`,
  },
  {
    slug: "free-cash-flow-vs-net-income",
    title: "Free cash flow vs net income: why profit and cash are different",
    description: "A company can report a profit and still run short of cash. How free cash flow is calculated, why it differs from net income, and the one adjustment beginners miss.",
    published: "2026-12-21",
    minutes: 6,
    lessons: ["cash-flow", "income-statement", "quality-ratios"],
    tool: ["/research/AAPL/financials", "See cash flow on a real company"],
    body: `
<p class="lxl-lede">Net income is an accounting measure of profit. Free cash flow is the cash a business actually generated after paying to keep itself running. Over many years the two should broadly agree. When they drift apart, it is worth finding out why.</p>
<p class="learn-formula"><code>Free cash flow = Cash from operations − Capital expenditure</code></p>
<h2>Why they differ</h2>
<ul>
<li><strong>Depreciation.</strong> A factory bought for cash years ago is expensed a little each year. That lowers net income without any cash leaving now.</li>
<li><strong>Working capital.</strong> Sales made on credit count as revenue before the customer pays. A company whose receivables or inventory grow faster than its sales is turning profit into IOUs and stock, not cash.</li>
<li><strong>Capital spending.</strong> Building data centres or stores costs cash today but only reaches the income statement slowly, through depreciation.</li>
</ul>
<h2>The adjustment beginners miss</h2>
<p>Pay given in shares rather than cash is added back when calculating cash from operations, because no cash left the company. But it is still a real cost: it gives part of the company to employees and dilutes existing owners. For companies that pay heavily in shares, subtract stock-based compensation from free cash flow, or at least watch whether the share count is rising.</p>
<h2>What healthy looks like</h2>
<p>Over a run of years, free cash flow close to or above net income is a good sign. Free cash flow persistently far below profit is a question to answer before you go any further: it can be heavy investment that will pay off, or earnings that are not turning into cash.</p>
<h2>Where people go wrong</h2>
<p class="learn-warning">Judging a single year. One big purchase or a timing difference in payments can swing free cash flow a lot. Look at three to five years together.</p>
<h2>How ImpliedLens helps</h2>
<p>The Financials tab shows cash from operations, capital expenditure and free cash flow next to net income for several years, straight from the company's filings, so the gap between profit and cash is easy to see.</p>`,
  },
  {
    slug: "researching-foreign-stocks-20-f",
    title: "Researching foreign stocks listed in the US: 20-F, 6-K and ADRs explained",
    description: "Companies such as TSMC, ASML and Alibaba report to the SEC differently from US companies. What a 20-F and a 6-K are, how ADRs work, and what to watch for.",
    published: "2026-12-21",
    minutes: 7,
    lessons: ["financials", "income-statement"],
    tool: ["/research/TSM/financials", "See TSMC's figures, converted to US dollars"],
    body: `
<p class="lxl-lede">Many of the world's largest companies trade in the US without being US companies. They file with the SEC too, but on different forms, often in another currency and sometimes under different accounting rules. A few terms make them much easier to research.</p>
<h2>Form 20-F: the annual report</h2>
<p>A 20-F is the foreign company's equivalent of the 10-K. It covers the business, risk factors, management's review and audited financial statements. It is due four months after the fiscal year ends, so it usually arrives later than a US company's annual report.</p>
<h2>Form 6-K: everything in between</h2>
<p>Foreign companies are not required to file quarterly reports like a US 10-Q. Instead, they file a 6-K whenever they publish material information at home: quarterly results if they produce them, announcements and shareholder letters. How often numbers arrive varies by company.</p>
<h2>Form 40-F</h2>
<p>Some Canadian companies file an annual report on Form 40-F, which largely uses the documents they already prepare for Canadian regulators.</p>
<h2>ADRs and ADSs</h2>
<p>Many foreign companies trade in the US through American depositary receipts. Each American depositary share stands for a set number of the company's ordinary shares at home: one TSMC ADS, for example, represents five ordinary shares. Per-share figures such as earnings per share must be put on the same basis as the ADS price before a P/E means anything.</p>
<h2>Currency and accounting</h2>
<ul>
<li>Figures are often reported in the home currency: New Taiwan dollars, euros, yuan. Converting them at the right exchange rate for each period matters.</li>
<li>Many foreign companies report under International Financial Reporting Standards (IFRS) rather than US rules. The big picture is similar, but line items and definitions can differ.</li>
<li>A share price in dollars can move with the currency even when nothing changes in the business.</li>
</ul>
<h2>Where people go wrong</h2>
<p class="learn-warning">Dividing a US dollar ADS price by earnings per ordinary share in another currency. Convert the currency and adjust for the ADS ratio first, or the P/E can be wrong by a large multiple.</p>
<h2>How ImpliedLens helps</h2>
<p>ImpliedLens reads foreign companies' 20-F, 40-F and 6-K filings, converts every figure to US dollars at Federal Reserve exchange rates, and restates per-share figures per ADS. Each column shows the form it came from, and hovering shows the original figure and the rate used.</p>`,
  },
];
