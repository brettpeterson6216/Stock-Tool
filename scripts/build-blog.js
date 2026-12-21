/* Generates /blog and one page per article at /blog/<slug> from
   scripts/blog-articles.js.

   The blog used to be three teaser cards on one page, with reading times for
   articles that did not exist. Each article now has its own URL, title,
   description, canonical link and Article data, and links the Academy
   lessons and the tool that go with it. The page shell is taken from
   about.html, as the Learn pages do, so the header cannot drift.

   Comparison pages at /vs/<slug> come from scripts/compare-pages.js.

   Run:  npm run build:blog
   Check: npm run check:blog
*/
"use strict";

const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
const P = (...p) => path.join(ROOT, ...p);
const CHECK = process.argv.includes("--check");
const articles = require("./blog-articles");
const comparisons = require("./compare-pages");
const { lessons } = require(P("public", "lessons-data.js"));
const lessonBySlug = Object.fromEntries(lessons.map(l => [l.slug, l]));

const esc = (s) => String(s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const SITE = "https://impliedlens.com";

const donor = fs.readFileSync(P("public", "about.html"), "utf8");
const HEAD = donor.slice(0, donor.indexOf('<aside class="static-rail"'));
const TAIL = donor.slice(donor.indexOf("  <footer>"));

function head(title, description, canonical, jsonLd, ogType) {
  let h = HEAD
    .replace(/<title>[^<]*<\/title>/, `<title>${esc(title)}</title>`)
    .replace(/(<meta name="description" content=")[^"]*(">)/, `$1${esc(description)}$2`)
    .replace(/(<meta property="og:title" content=")[^"]*(">)/, `$1${esc(title)}$2`)
    .replace(/(<meta name="twitter:title" content=")[^"]*(">)/, `$1${esc(title)}$2`)
    .replace(/(<meta property="og:description" content=")[^"]*(">)/, `$1${esc(description)}$2`)
    .replace(/(<meta name="twitter:description" content=")[^"]*(">)/, `$1${esc(description)}$2`)
    .replace(/https:\/\/impliedlens\.com\/about/g, `${SITE}${canonical}`);
  if (ogType) h = h.replace(/<meta property="og:type" content="[^"]*">/, `<meta property="og:type" content="${ogType}">`);
  if (jsonLd) {
    const json = JSON.stringify(jsonLd).replace(/</g, "\\u003c");
    h = h.replace("</head>", `<script type="application/ld+json">${json}</script>\n</head>`);
  }
  return h;
}

function longDate(iso) {
  const d = new Date(iso + "T12:00:00Z");
  return d.toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric", timeZone: "UTC" });
}

function rail(active) {
  const rows = articles.map(a =>
    `  <a href="/blog/${a.slug}"${a.slug === active ? ' class="active"' : ""}>${esc(a.title.split(":")[0])}</a>`
  ).join("\n");
  return `<aside class="static-rail" aria-label="Articles">\n`
    + `  <div class="static-rail-label">Blog</div>\n`
    + `  <a href="/blog"${active ? "" : ' class="active"'}>All articles</a>\n${rows}\n`
    + `  <div class="static-rail-label">Learn</div>\n`
    + `  <a href="/start-investing">Beginner's guide</a>\n  <a href="/learn">All lessons</a>\n</aside>\n`;
}

const NOTE = `<p><small>For education only. Nothing here is a recommendation to buy or sell any security or personal financial advice. Published by ImpliedLens; figures in worked examples are illustrative.</small></p>`;

function indexPage() {
  const list = articles.map(a => `        <li><a href="/blog/${a.slug}">`
    + `<span class="lxl-text"><strong>${esc(a.title)}</strong><span>${esc(a.description)}</span></span>`
    + `<em>${a.minutes} min</em></a></li>`).join("\n");
  const ld = {
    "@context": "https://schema.org", "@type": "Blog", name: "ImpliedLens blog", url: `${SITE}/blog`,
    publisher: { "@type": "Organization", name: "ImpliedLens", url: SITE },
    blogPost: articles.map(a => ({ "@type": "BlogPosting", headline: a.title, url: `${SITE}/blog/${a.slug}`, datePublished: a.published })),
  };
  return head("Investing articles for beginners and serious investors | ImpliedLens",
      "Plain-English articles on reading financial statements, valuation and what a stock price assumes, from the ImpliedLens research team.",
      "/blog", ld)
    + rail(null)
    + `
  <main class="lxl" id="blog-main">
    <header class="lxl-hero">
      <span class="lxl-kicker">Blog</span>
      <h1>Articles</h1>
      <p>One question per article, answered in plain English, with the arithmetic shown and links to the lessons and tools that go further. New to investing? Start with the <a href="/start-investing">beginner's guide</a>.</p>
    </header>
    <section class="lxl-level" aria-label="All articles">
      <ol class="lxl-list lxl-list-plain">
${list}
      </ol>
    </section>
    <section class="lxl-level" aria-labelledby="blog-vs">
      <header class="lxl-level-head">
        <span class="lxl-level-num">vs</span>
        <div><h2 id="blog-vs">How ImpliedLens compares</h2><p>Honest comparisons with other research tools, including where they are stronger. Published by ImpliedLens, with sources.</p></div>
        <span></span>
      </header>
      <ol class="lxl-list lxl-list-plain">
${comparisons.map(c => `        <li><a href="/vs/${c.slug}"><span class="lxl-text"><strong>ImpliedLens vs ${esc(c.name)}</strong><span>${esc(c.description)}</span></span><em></em></a></li>`).join("\n")}
      </ol>
    </section>
  </main>
`
    + TAIL;
}

function articlePage(a) {
  const ls = a.lessons.map(slug => {
    const l = lessonBySlug[slug];
    if (!l) throw new Error(`blog ${a.slug}: unknown lesson ${slug}`);
    return l;
  });
  const ld = {
    "@context": "https://schema.org", "@type": "Article",
    headline: a.title, description: a.description,
    datePublished: a.published, dateModified: a.updated || a.published,
    mainEntityOfPage: `${SITE}/blog/${a.slug}`,
    author: { "@type": "Organization", name: "ImpliedLens", url: SITE },
    publisher: { "@type": "Organization", name: "ImpliedLens", url: SITE, logo: { "@type": "ImageObject", url: `${SITE}/logo-mark-102.png` } },
    image: `${SITE}/social-card.png`,
  };
  const others = articles.filter(x => x.slug !== a.slug).slice(0, 3);
  return head(`${a.title} | ImpliedLens`, a.description, `/blog/${a.slug}`, ld, "article")
    + rail(a.slug)
    + `
  <main class="lxl lxl-lesson" id="blog-main">
    <header class="lxl-hero">
      <a class="lxl-crumb" href="/blog">Blog</a>
      <span class="lxl-kicker">ImpliedLens · <time datetime="${a.published}">${longDate(a.published)}</time> · ${a.minutes} min read</span>
      <h1>${esc(a.title)}</h1>
      <p>${esc(a.description)}</p>
    </header>
    <article class="prose lxl-body">
${a.body.trim()}
    ${NOTE}
    </article>
    <section class="lxl-level" aria-labelledby="blog-lessons">
      <header class="lxl-level-head">
        <span class="lxl-level-num">→</span>
        <div><h2 id="blog-lessons">Go deeper in the Academy</h2><p>Free lessons with a short quiz and an exercise on a real company.</p></div>
        <span></span>
      </header>
      <ol class="lxl-list">
${ls.map(l => `        <li><a href="/learn/${l.slug}" data-lesson="${l.slug}">`
      + `<span class="lxl-check" aria-hidden="true"></span>`
      + `<span class="lxl-text"><strong>${esc(l.title)}</strong><span>${esc(l.summary)}</span></span>`
      + `<em>${l.minutes} min</em></a></li>`).join("\n")}
      </ol>
      <div class="lxl-try-actions">
        <a href="${a.tool[0]}" class="lxl-btn lxl-btn-ghost">${esc(a.tool[1])} →</a>
      </div>
    </section>
    <nav class="lxl-seq" aria-label="More articles">
      ${others.map(o => `<a href="/blog/${o.slug}" class="lxl-next"><span>Read next</span>${esc(o.title)}</a>`).join("\n      ")}
    </nav>
  </main>
`
    + TAIL;
}


function vsPage(c) {
  const title = `ImpliedLens vs ${c.name}: an honest comparison`;
  const ld = {
    "@context": "https://schema.org", "@type": "Article",
    headline: title, description: c.description,
    datePublished: c.checked, dateModified: c.checked,
    mainEntityOfPage: `${SITE}/vs/${c.slug}`,
    author: { "@type": "Organization", name: "ImpliedLens", url: SITE },
    publisher: { "@type": "Organization", name: "ImpliedLens", url: SITE },
  };
  const rows = c.rows.map(([k, them, us]) =>
    `        <tr><th scope="row">${esc(k)}</th><td data-label="${esc(c.name)}">${esc(them)}</td><td data-label="ImpliedLens">${esc(us)}</td></tr>`).join("\n");
  return head(`${title} | ImpliedLens`, c.description, `/vs/${c.slug}`, ld, "article")
    + rail(null)
    + `
  <main class="lxl lxl-lesson" id="blog-main">
    <header class="lxl-hero">
      <a class="lxl-crumb" href="/blog">Blog</a>
      <span class="lxl-kicker">Comparison · checked <time datetime="${c.checked}">${longDate(c.checked)}</time></span>
      <h1>${esc(title)}</h1>
      <p>${esc(c.intro)}</p>
    </header>
    <article class="prose lxl-body">
    <p><strong>Disclosure:</strong> this page is published by ImpliedLens, one of the two products compared. Facts about ${esc(c.name)} come from its own website, read on ${longDate(c.checked)}, and are listed under Sources below. Prices and features change; check theirs before you decide. Spotted something out of date? Tell us at <a href="mailto:support@impliedlens.com?subject=Comparison%20correction">support@impliedlens.com</a> and we will correct it.</p>
    <h2>At a glance</h2>
    <div class="lxl-vs-wrap">
      <table class="lxl-vs">
        <thead><tr><th scope="col"></th><th scope="col">${esc(c.name)}</th><th scope="col">ImpliedLens</th></tr></thead>
        <tbody>
${rows}
        </tbody>
      </table>
    </div>
    <h2>Where ${esc(c.name)} is stronger</h2>
    <ul>
${c.theyAreStronger.map(t => `      <li>${esc(t)}</li>`).join("\n")}
    </ul>
    <h2>Where ImpliedLens is different</h2>
    <ul>
${c.weAreDifferent.map(t => `      <li>${esc(t)}</li>`).join("\n")}
    </ul>
    <h2>Which to choose</h2>
    <p>${esc(c.choose)}</p>
    <h2>Sources</h2>
    <ul>
${c.sources.map(([label, url]) => `      <li><a href="${esc(url)}" rel="noopener nofollow">${esc(label)}</a></li>`).join("\n")}
      <li><a href="/pricing">ImpliedLens pricing</a> · <a href="/data-sources">ImpliedLens data sources</a> · <a href="/methodology">LensScore methodology</a></li>
    </ul>
    </article>
    <nav class="lxl-seq" aria-label="Other comparisons">
      ${comparisons.filter(o => o.slug !== c.slug).map(o => `<a href="/vs/${o.slug}" class="lxl-next"><span>Compare</span>ImpliedLens vs ${esc(o.name)}</a>`).join("\n      ")}
    </nav>
  </main>
`
    + TAIL;
}

const written = [];
function emit(rel, html) {
  const file = P("public", rel);
  if (CHECK) {
    const cur = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null;
    if (cur === null || cur.replace(/\r\n/g, "\n") !== html.replace(/\r\n/g, "\n")) {
      throw new Error(`Blog pages are out of date: public/${rel}. Run npm run build:blog.`);
    }
  } else {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, html);
  }
  written.push(rel);
}

const seen = new Set();
for (const a of articles) {
  if (!/^[a-z0-9-]{3,80}$/.test(a.slug) || seen.has(a.slug)) throw new Error(`bad or duplicate blog slug: ${a.slug}`);
  seen.add(a.slug);
}
emit("blog.html", indexPage());
articles.forEach(a => emit(path.join("blog", `${a.slug}.html`), articlePage(a)));
comparisons.forEach(c => emit(path.join("vs", `${c.slug}.html`), vsPage(c)));
console.log(`${CHECK ? "Verified" : "Built"} ${written.length} blog pages from scripts/blog-articles.js`);

