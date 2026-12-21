/* Generates the public Learn pages from public/lessons-data.js.

   The lessons used to exist only inside the application, behind
   /?view=tool&section=education — a query string, not a URL. Nothing could
   link to a lesson, no search engine could index one, and reading any of it
   meant loading the whole app first. For the part of the site meant to bring
   people IN, it was the least reachable thing on it.

   These are generated as real files rather than rendered per request for the
   same reason the other static pages are files: they go through
   lib/asset-stamp.js like everything else, the header stays byte-identical to
   every other page (test/header-contract.test.js hashes it), and there is no
   template engine to keep in sync with a shell that changes.

   Run:  npm run build:learn
   Check: npm run check:learn
*/
"use strict";

/* Where each lesson's "Try it now" button goes. The lessons were written
   against the original app's sections; these are the pages that replaced them. */
const TOOL_HREF = {
  analyze: "/research", financials: "/research/AAPL/financials", earnings: "/research/AAPL/earnings",
  advmetrics: "/research/AAPL", "lens-score": "/methodology", projection: "/projection",
  dcf: "/research/AAPL/projection#pj-dcf", reports: "/saved", thesis: "/saved#theses",
};
function toolHref(l) { return TOOL_HREF[l.tool] || "/research"; }

const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
const P = (...p) => path.join(ROOT, ...p);
const CHECK = process.argv.includes("--check");
const { lessons } = require(P("public", "lessons-data.js"));

const esc = (s) => String(s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/* The shell comes from a page that already exists, so the header cannot drift.
   Everything between the nav and the footer is ours. */
const donor = fs.readFileSync(P("public", "about.html"), "utf8");
const HEAD = donor.slice(0, donor.indexOf('<aside class="static-rail"'));
const TAIL = donor.slice(donor.indexOf("  <footer>"));

function head(title, description, canonical) {
  return HEAD
    .replace(/<title>[^<]*<\/title>/, `<title>${esc(title)}</title>`)
    .replace(/(<meta name="description" content=")[^"]*(">)/, `$1${esc(description)}$2`)
    .replace(/(<meta property="og:title" content=")[^"]*(">)/, `$1${esc(title)}$2`)
    .replace(/(<meta name="twitter:title" content=")[^"]*(">)/, `$1${esc(title)}$2`)
    .replace(/(<meta property="og:description" content=")[^"]*(">)/, `$1${esc(description)}$2`)
    .replace(/(<meta name="twitter:description" content=")[^"]*(">)/, `$1${esc(description)}$2`)
    .replace(/https:\/\/impliedlens\.com\/about/g, `https://impliedlens.com${canonical}`);
}

function rail(active) {
  const rows = lessons.map(l =>
    `  <a href="/learn/${l.slug}"${l.slug === active ? ' class="active"' : ""}>${esc(l.title.split(":")[0])}</a>`
  ).join("\n");
  return `<aside class="static-rail" aria-label="Lessons">\n`
    + `  <div class="static-rail-label">Learn</div>\n`
    + `  <a href="/learn"${active ? "" : ' class="active"'}>All lessons</a>\n`
    + `  <a href="/start-investing"${active === "start-investing" ? ' class="active"' : ""}>Beginner's guide: start here</a>\n${rows}\n</aside>\n`;
}

const LEVEL_BLURB = {
  1: "What a stock is, how trading works, and how much risk to take.",
  2: "Read the three financial statements and judge business quality.",
  3: "Multiples, discounted cash flow, and what the price already assumes.",
  4: "Trends, support and resistance, indicators, and LensScore.",
  5: "Earnings season, writing a thesis, running a portfolio, and avoiding the classic mistakes.",
};
const PROGRESS_SCRIPT = `  <script defer src="/learn-progress.js?v=20261001-1"></script>\n`;

function levels() {
  const out = [];
  for (const l of lessons) {
    let g = out.find(x => x.level === l.level);
    if (!g) out.push(g = { level: l.level, name: l.group, items: [] });
    g.items.push(l);
  }
  return out;
}

function indexPage() {
  const total = lessons.length;
  const minutes = lessons.reduce((a, l) => a + l.minutes, 0);
  const sections = levels().map(g => `
    <section class="lxl-level" aria-labelledby="lxl-level-${g.level}">
      <header class="lxl-level-head">
        <span class="lxl-level-num">${g.level}</span>
        <div>
          <h2 id="lxl-level-${g.level}">${esc(g.name.replace(/^Level \d+ · /, ""))}</h2>
          <p>${esc(LEVEL_BLURB[g.level] || "")}</p>
        </div>
        <span class="lxl-level-count" data-level-count="${g.level}">${g.items.length} lessons</span>
      </header>
      <ol class="lxl-list">
${g.items.map(l => `        <li><a href="/learn/${l.slug}" data-lesson="${l.slug}">`
      + `<span class="lxl-check" aria-hidden="true"></span>`
      + `<span class="lxl-text"><strong>${esc(l.title)}</strong><span>${esc(l.summary)}</span></span>`
      + `<em>${l.minutes} min</em></a></li>`).join("\n")}
      </ol>
    </section>`).join("\n");
  return head("Learn to invest — free stock market course | ImpliedLens",
      "A free, structured course from your first stock to building a valuation: financial statements, valuation, charts, earnings and portfolio process, with quizzes.",
      "/learn")
    + rail(null)
    + `
  <main class="lxl" id="learn-main">
    <header class="lxl-hero">
      <span class="lxl-kicker">ImpliedLens Academy · Free</span>
      <h1>From your first stock to a <em>professional process</em>.</h1>
      <p>${total} short lessons in five levels, about ${Math.round(minutes / 5) * 5} minutes in total. Each one ends with a quick quiz and an exercise on a real company. No account needed, nothing held back for subscribers. New to investing? The <a href="/start-investing">beginner's guide</a> puts them in order.</p>
      <div class="lxl-progress" id="lxl-progress" data-total="${total}" hidden>
        <div class="lxl-progress-bar"><i id="lxl-progress-fill"></i></div>
        <span id="lxl-progress-label">0 of ${total} complete</span>
      </div>
      <div class="lxl-hero-actions">
        <a href="/learn/${lessons[0].slug}" class="lxl-btn lxl-btn-gold" id="lxl-continue">Start lesson 1 →</a>
        <a href="/signup?source=learn_index" class="lxl-btn lxl-btn-ghost" data-show="guest">Create a free account</a>
      </div>
    </header>
${sections}
    <aside class="lxl-cta" data-show="guest">
      <div>
        <h2>Practise on real companies</h2>
        <p>Every lesson links to the tool it teaches. A free account gives you ${"{{FREE_DAILY_LIMIT}}"} analyses a day, SEC financial statements and watchlists.</p>
      </div>
      <a href="/signup?source=learn_index_cta" class="lxl-btn lxl-btn-gold" data-show="guest">Create free account</a>
    </aside>
  </main>
`
    + PROGRESS_SCRIPT
    + TAIL;
}

function quizHtml(l) {
  if (!Array.isArray(l.quiz) || !l.quiz.length) return "";
  return `
    <section class="lxl-quiz" aria-labelledby="lxl-quiz-title">
      <h2 id="lxl-quiz-title">Check your understanding</h2>
${l.quiz.map((q, i) => `      <div class="lxl-q" data-answer="${q.answer}">
        <p class="lxl-q-text"><b>${i + 1}.</b> ${esc(q.q)}</p>
        <ol class="lxl-opts" type="A">
${q.options.map((o, j) => `          <li><button type="button" data-opt="${j}" aria-pressed="false">${esc(o)}</button></li>`).join("\n")}
        </ol>
        <p class="lxl-verdict" role="status" aria-live="polite"></p>
        <details class="lxl-why"><summary>Show answer</summary><p><b>${esc(q.options[q.answer])}.</b> ${esc(q.why)}</p></details>
      </div>`).join("\n")}
    </section>`;
}

function lessonPage(l, i) {
  const prev = lessons[i - 1], next = lessons[i + 1];
  const nav = [
    prev ? `<a href="/learn/${prev.slug}" class="lxl-prev"><span>Previous</span>${esc(prev.title)}</a>` : "<span></span>",
    next ? `<a href="/learn/${next.slug}" class="lxl-next"><span>Next</span>${esc(next.title)}</a>` : `<a href="/learn" class="lxl-next"><span>Finished</span>Back to all lessons</a>`,
  ].join("\n      ");
  return head(`${l.title} — ImpliedLens`, l.summary, `/learn/${l.slug}`)
    + rail(l.slug)
    + `
  <main class="lxl lxl-lesson" id="lesson-main" data-lesson="${l.slug}" data-index="${i + 1}" data-total="${lessons.length}">
    <header class="lxl-hero">
      <a class="lxl-crumb" href="/learn">Academy</a>
      <span class="lxl-kicker">${esc(l.group)} · Lesson ${i + 1} of ${lessons.length} · ${l.minutes} min</span>
      <h1>${esc(l.title)}</h1>
      <p>${esc(l.summary)}</p>
    </header>
    <article class="prose lxl-body">
    <p class="lxl-lede">${esc(l.opening)}</p>
    <p>${esc(l.body)}</p>
    <h2>What to look at</h2>
    <ul>
${l.points.map(p => `      <li>${esc(p)}</li>`).join("\n")}
    </ul>
    <h2>The shape of it</h2>
    <p class="learn-formula"><code>${esc(l.formula)}</code></p>
    <h2>An example</h2>
    <p>${esc(l.example)}</p>
    <h2>Where people go wrong</h2>
    <p class="learn-warning">${esc(l.warning)}</p>
    <p>${esc(l.closing)}</p>
    </article>
${quizHtml(l)}
    <section class="lxl-try" aria-labelledby="lxl-try-title">
      <h2 id="lxl-try-title">Try it now</h2>
      <p>${esc(l.tryIt)}</p>
      <div class="lxl-try-actions">
        <a href="${toolHref(l)}" class="lxl-btn lxl-btn-gold">${esc(l.toolLabel)} →</a>
        <button type="button" class="lxl-btn lxl-btn-ghost" id="lxl-complete" hidden>Mark lesson complete</button>
      </div>
    </section>
    <nav class="lxl-seq" aria-label="Lessons">
      ${nav}
    </nav>
  </main>
`
    + PROGRESS_SCRIPT
    + TAIL;
}

/* The beginner's path: /start-investing.
   One page for someone who has never bought a stock. It is a guide, not a
   pitch: each step explains the idea in plain words, lists the Academy
   lessons that teach it, and links the one ImpliedLens page where you can
   try it on a real company. The FAQ at the bottom is also given to search
   engines as FAQPage data, so it must say exactly what the page says. */
const START_STEPS = [
  {
    title: "Know what you are buying",
    lessons: ["what-is-a-stock", "how-markets-work"],
    body: [
      "A share is a small piece of ownership in a real business. Over long periods its price tends to follow what that business earns per share; over weeks it mostly follows mood and money flows. Keeping that split in mind is most of the battle.",
      "Compare companies by market value (share price × shares outstanding) and by what they earn, never by the price of one share. A $5 stock can be a $100 billion company.",
    ],
    tool: ["/research/AAPL", "Open a company page"],
    toolNote: "Find Apple's price and market value, and you have already used the first lesson.",
  },
  {
    title: "Decide how much you need to pick at all",
    lessons: ["index-funds-first", "risk-and-sizing"],
    body: [
      "A low-cost index fund owns hundreds of companies at once and has historically been hard to beat. For most people it is a sensible core, and it is the benchmark any stock you pick has to beat after costs and taxes.",
      "If you do pick stocks, size each position so that one being badly wrong would hurt, not ruin you. Diversification is what lets you be wrong sometimes and still be fine.",
    ],
    tool: ["/compound-calculator", "Open the compound calculator"],
    toolNote: "See what regular contributions grow into at a rate you choose. The rate is your assumption, not a promise.",
  },
  {
    title: "Read the business",
    lessons: ["income-statement", "balance-sheet", "cash-flow", "quality-ratios", "financials"],
    body: [
      "Three statements tell you almost everything: the income statement (what it sold and kept), the balance sheet (what it owns and owes) and the cash-flow statement (the cash that actually came in). US public companies file them with the SEC in their annual report (Form 10-K) and interim reports.",
      "A few ratios separate strong businesses from average ones: how fast revenue grows, how much of it becomes profit, how much it earns on the money invested in it, and how much debt it carries.",
    ],
    tool: ["/research/AAPL/financials", "Open Apple's financial statements"],
    toolNote: "Every figure on that page comes from the company's own filings, and each column links to the filing it came from.",
  },
  {
    title: "Judge the price",
    lessons: ["valuation-multiples", "dcf-basics", "priced-in"],
    body: [
      "A great company can still be a poor investment if you pay too much. Multiples such as price-to-earnings give a quick read; a discounted cash-flow model makes you spell out what you believe about growth, margins and the return you want.",
      "The most useful question runs backwards: what is the market already assuming? If the price only makes sense with growth the company has never delivered, the risk is on your side.",
    ],
    tool: ["/research/AAPL/projection", "Open the Projection Lab"],
    toolNote: "Change the growth, margin and multiple yourself and see the result. The outputs are scenarios built from your inputs, not forecasts.",
  },
  {
    title: "Compare it with its peers",
    lessons: ["lens-score"],
    body: [
      "A number means little on its own. A 20% operating margin is excellent for a retailer and ordinary for a software company, so judge each company against businesses like it.",
      "LensScore grades a company from 0 to 10 against its peers on value, growth, profitability, financial health and price momentum, using reported figures and market prices. It is a starting point for questions, not a verdict.",
    ],
    tool: ["/methodology", "See how LensScore is calculated"],
    toolNote: "The method is published in full, including what it leaves out.",
  },
  {
    title: "Write it down and keep score",
    lessons: ["thesis", "earnings-season", "portfolio-process", "behavioral-mistakes"],
    body: [
      "Before you buy, write two or three sentences on why, and what would prove you wrong. Then check them each quarter when the company reports, instead of reacting to the price.",
      "Most investing losses come from behaviour, not maths: selling in a panic, buying what has already run, or never admitting a thesis has broken. A written plan is the cheapest protection there is.",
    ],
    tool: ["/watchlist", "Start a watchlist"],
    toolNote: "Keep the companies you are studying in one list and come back to them each quarter.",
  },
  {
    title: "Charts come last, and are optional",
    lessons: ["trend-support-resistance", "charts"],
    body: [
      "Price charts show what other investors are doing, not what the business is worth. They can help with timing and with spotting when a story has changed, but they work best on top of the steps above, not instead of them.",
    ],
    tool: ["/research/AAPL", "Open a price chart"],
    toolNote: "Daily, weekly and monthly charts with common indicators, from licensed market data.",
  },
];

const START_FAQ = [
  ["Do I need an account to learn here?",
   "No. The Academy's lessons and this guide are free and open to everyone, with no account. Guests can run {{GUEST_DAILY_LIMIT}} company analyses a day; a free account raises that to {{FREE_DAILY_LIMIT}}."],
  ["Should I buy individual stocks or an index fund?",
   "For most people a low-cost index fund is a sensible core, because it is diversified and cheap. Picking individual stocks only makes sense if you are willing to do the research and to measure your results against that index."],
  ["How much money do I need to start?",
   "There is no fixed amount. Many brokers sell fractional shares, so the more important questions are whether you have an emergency fund first and whether you can leave the money invested for years."],
  ["Does ImpliedLens tell me what to buy?",
   "No. ImpliedLens shows what companies have reported, how they compare with their peers and what their price assumes. It does not give buy or sell recommendations or personal financial advice."],
  ["Where does the data come from?",
   "Financial statements come from the companies' own SEC filings, including foreign companies' annual and interim reports converted to US dollars. Prices come from a licensed market-data provider. The Data sources page lists each one."],
];

function startPage() {
  const bySlug = Object.fromEntries(lessons.map(l => [l.slug, l]));
  const steps = START_STEPS.map((s, i) => {
    const ls = s.lessons.map(slug => {
      const l = bySlug[slug];
      if (!l) throw new Error(`start-investing: unknown lesson ${slug}`);
      return l;
    });
    const mins = ls.reduce((a, l) => a + l.minutes, 0);
    return `
    <section class="lxl-level" aria-labelledby="start-step-${i + 1}">
      <header class="lxl-level-head">
        <span class="lxl-level-num">${i + 1}</span>
        <div>
          <h2 id="start-step-${i + 1}">${esc(s.title)}</h2>
        </div>
        <span class="lxl-level-count">${ls.length} lesson${ls.length > 1 ? "s" : ""} · ${mins} min</span>
      </header>
      <div class="lxl-body">
${s.body.map(p => `        <p>${esc(p)}</p>`).join("\n")}
      </div>
      <ol class="lxl-list">
${ls.map(l => `        <li><a href="/learn/${l.slug}" data-lesson="${l.slug}">`
      + `<span class="lxl-check" aria-hidden="true"></span>`
      + `<span class="lxl-text"><strong>${esc(l.title)}</strong><span>${esc(l.summary)}</span></span>`
      + `<em>${l.minutes} min</em></a></li>`).join("\n")}
      </ol>
      <div class="lxl-body"><p>${esc(s.toolNote)}</p></div>
      <div class="lxl-try-actions">
        <a href="${s.tool[0]}" class="lxl-btn lxl-btn-ghost">${esc(s.tool[1])} →</a>
      </div>
    </section>`;
  }).join("\n");

  const faqJson = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: START_FAQ.map(([q, a]) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a } })),
  }).replace(/</g, "\\u003c");

  return head("How to start investing: a beginner's path to researching stocks | ImpliedLens",
      "A free, plain-English path for beginners: what a stock is, why index funds come first, how to read a company's financial statements, judge its price and keep a written plan, with lessons and tools for each step.",
      "/start-investing")
      .replace("</head>", `<script type="application/ld+json">${faqJson}</script>\n</head>`)
    + rail("start-investing")
    + `
  <main class="lxl" id="learn-main">
    <header class="lxl-hero">
      <a class="lxl-crumb" href="/learn">Academy</a>
      <span class="lxl-kicker">Beginner's guide · Free, no account needed</span>
      <h1>How to start investing, one step at a time</h1>
      <p>This is the order we would teach it to a friend who has never bought a stock. Each step explains one idea in plain words, points to the short lessons that go deeper, and links the page where you can try it on a real company. Nothing here is a recommendation to buy or sell anything.</p>
      <div class="lxl-hero-actions">
        <a href="/learn/${START_STEPS[0].lessons[0]}" class="lxl-btn lxl-btn-gold">Start with lesson 1 →</a>
        <a href="/learn" class="lxl-btn lxl-btn-ghost">See all ${lessons.length} lessons</a>
      </div>
    </header>
${steps}
    <section class="lxl-level" aria-labelledby="start-facts">
      <header class="lxl-level-head">
        <span class="lxl-level-num">i</span>
        <div><h2 id="start-facts">Facts, assumptions and expectations</h2></div>
        <span></span>
      </header>
      <div class="lxl-body">
        <p>Three kinds of number appear on every stock page, and they deserve different amounts of trust. <strong>Reported figures</strong>, such as revenue and net income, come from the company's filings. <strong>Market figures</strong>, such as the share price and the P/E ratio, are set by buyers and sellers every day. <strong>Model figures</strong>, such as a projected price, are only as good as the assumptions you feed them.</p>
        <p>ImpliedLens labels each one, so you always know which you are looking at. The lesson on <a href="/learn/financials">separating reported facts from your assumptions</a> explains why this matters more than any single ratio.</p>
      </div>
    </section>
    <section class="lxl-level" aria-labelledby="start-faq">
      <header class="lxl-level-head">
        <span class="lxl-level-num">?</span>
        <div><h2 id="start-faq">Common questions</h2></div>
        <span></span>
      </header>
      <div class="lxl-body">
${START_FAQ.map(([q, a]) => `        <h3>${esc(q)}</h3>\n        <p>${esc(a)}</p>`).join("\n")}
        <p>See also: <a href="/data-sources">Data sources</a> · <a href="/methodology">Methodology</a> · <a href="/research-process">Research process</a></p>
      </div>
    </section>
  </main>
`
    + PROGRESS_SCRIPT
    + TAIL;
}

const written = [];
function emit(rel, html) {
  const file = P("public", rel);
  if (CHECK) {
    const cur = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null;
    if (cur === null || cur.replace(/\r\n/g, "\n") !== html.replace(/\r\n/g, "\n")) {
      throw new Error(`Learn pages are out of date: public/${rel}. Run npm run build:learn.`);
    }
  } else {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, html);
  }
  written.push(rel);
}

emit("learn.html", indexPage());
emit("start-investing.html", startPage());
lessons.forEach((l, i) => emit(path.join("learn", `${l.slug}.html`), lessonPage(l, i)));
console.log(`${CHECK ? "Verified" : "Built"} ${written.length} Learn pages from public/lessons-data.js`);
