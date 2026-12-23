"use strict";

/* ═══════════════════════════════════════════════════════════════════════════
   Cache-busting that cannot be forgotten.

   Every stylesheet and script on this site is served with
   `Cache-Control: public, max-age=604800` and referenced with a hand-written
   `?v=` token. There are eleven distinct tokens across the HTML - ?v=20260906-8
   on 101 references, ?v=20260907-16 on 22, ?v=4 on 19 - and nothing updates
   them but somebody remembering to. Two deploys in a row changed the contents
   of public/surface.css without changing its token, so every browser that had
   already loaded the page kept serving the old sheet from cache, for up to a
   week, and the fixes did not reach anyone who had visited before.

   The token is now the build: the commit in production, the boot time
   locally. HTML is served with no-cache/must-revalidate already, so a deploy
   changes the token, the token changes every asset URL, and the browser
   fetches the new file. Nothing to remember.
   ═══════════════════════════════════════════════════════════════════════════ */

const fs = require("fs");
const buildInfo = require("./build-info");
const { bundleStyles } = require("./style-delivery");
const { renderProductTemplate } = require("./product-template");

const STAMP = buildInfo.shortCommit && buildInfo.shortCommit !== "local"
  ? buildInfo.shortCommit
  : String(Date.parse(buildInfo.startedAt) || Date.now());

/* Only inside href="" and src="", and only for root-relative paths. Written
   without the leading-slash requirement this rewrote
   `https://youtube.com/watch?v=abc123` into `watch?v=<commit>` - a `?v=` is
   legitimate in a link, and an absolute URL is somebody else's cache to
   manage. */
const REPLACE_EXISTING = /(\s(?:href|src)=")(\/[^"?]*)\?v=[^"]*(")/g;
/* And local stylesheets, scripts and brand images that were never given a
   token at all still need one, or they keep their seven-day cache across a
   deploy. The icons matter as much as the code here: a browser that has the
   old favicon cached will happily show it for a week after the logo changes,
   and a bookmark or a tab keeps it longer than that. */
const ADD_MISSING = /(\s(?:href|src)=")(\/[^":?#]+\.(?:css|js|svg|png|ico|webmanifest))(")/g;
/* And the social card, which lives in meta content="" rather than href="" and
   so was the one asset on the site whose URL could never change.

   Every scraper - X, LinkedIn, Slack, iMessage - caches og:image by URL and
   holds it for a long time. https://impliedlens.com/social-card.png is a fixed
   string, so when the card artwork was replaced, every platform that had ever
   scraped the site kept serving the old picture, and would have kept serving
   it indefinitely: there is no deploy that changes that URL and nothing to
   expire. A link posted to X in September still rendered the card from July.

   Restricted to our own origin and to real image extensions, for the same
   reason ADD_MISSING is restricted to root-relative paths: an absolute URL to
   somebody else's host is their cache to manage, not ours.

   Two origins count as ours, not one: the static pages hardcode the canonical
   https://impliedlens.com, while routes/stock-landing.js builds its tags from
   APP_URL, which is localhost under test and in dev. Match only one and the
   other set of pages goes unstamped - and an unstamped card that only shows up
   in production is exactly the kind of regression nobody sees until it has
   been posted. */
const escapeRe = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const OURS = [...new Set([
  String(require("./config").APP_URL || "").replace(/\/+$/, ""),
  "https://impliedlens.com",
])].filter(Boolean);
const STAMP_META_IMAGE = new RegExp(
  '(<meta\\s[^>]*\\scontent=")((?:' + OURS.map(escapeRe).join("|") +
  ')?\\/[^":?#]+\\.(?:png|jpe?g|webp))(")', "gi");

/* ── The four faces the top bar is made of ──────────────────────────────────
   Measured, not guessed: every page's toolbar renders in Plus Jakarta Sans at
   400, 500, 600 and 600-italic, and nothing in it uses 700.

   The pages that preloaded anything preloaded 400 and 700 -- one face the bar
   needs and one it never asks for -- so on a cold load the bar painted in the
   system fallback and relaid out when 500 and 600 finally arrived. That is
   the toolbar "moving for a second" on a tab switch: the tab strip measured
   510px in the fallback and 535px once the real faces landed, a 25px reflow
   on every page in the site. index.html preloaded nothing at all.

   Declared here rather than in twenty heads, because a generated page (the
   Learn set) cannot carry a hand-written link and a hand-written one drifts.
   Unstamped on purpose: il-fonts.css references these files with no version
   query, and a preload whose URL does not match the @font-face src to the
   byte is a second download, not a head start. */
const TOOLBAR_FONTS = [
  "plus-jakarta-sans-latin-400-normal.woff2",
  "plus-jakarta-sans-latin-500-normal.woff2",
  "plus-jakarta-sans-latin-600-normal.woff2",
  "plus-jakarta-sans-latin-600-italic.woff2",
  /* Not in the bar, but it was already preloaded site-wide and the headings
     below the bar use it; dropping it would trade one reflow for another. */
  "plus-jakarta-sans-latin-700-normal.woff2",
];
const FONT_PRELOAD_TAGS = TOOLBAR_FONTS.map(f =>
  `<link rel="preload" as="font" type="font/woff2" crossorigin ` +
  `href="/vendor/fonts/plus-jakarta-sans-files/${f}">`).join("\n");
/* Any hand-written Plus Jakarta preload, stamped or not, so the injected set
   is the only one and a page cannot end up asking for 400 twice. */
const EXISTING_FONT_PRELOAD =
  /[ \t]*<link\b[^>]*\brel=["']preload["'][^>]*\bas=["']font["'][^>]*plus-jakarta[^>]*>\s*/gi;

function injectFontPreloads(html) {
  /* The rebuilt app pages (public/app/) are set in Inter and never ask for
     Plus Jakarta; preloading four faces they do not use would be pure waste. */
  if (/<meta name="il-app"/i.test(html)) return String(html).replace(EXISTING_FONT_PRELOAD, "");
  const stripped = String(html).replace(EXISTING_FONT_PRELOAD, "");
  /* First in <head>: a preload that arrives after the stylesheet link is
     racing the thing it exists to get ahead of. */
  return stripped.replace(/<head(\s[^>]*)?>/i, m => `${m}\n${FONT_PRELOAD_TAGS}`);
}

/* ── One top bar for every page ────────────────────────────────────────
   The older pages each carry their own hand-written copy of the old bar
   (#main-nav), and copies drift. Every such page now gets the same bar as
   the app: shell.css and shell.js (public/app/), an empty header and phone
   tab bar for it to fill, and a class that hides the old bar. The old
   markup stays in place, hidden, because the older scripts still look up
   elements inside it. */
/* The site bar, drawn by the same code the browser uses (public/app/shell.js)
   and written into the page as declarative shadow DOM, so it is in the first
   frame of every page. `tab` is the tab to mark as current. */
const shellMarkup = require("../public/app/shell.js");

function tabForFile(absPath) {
  const f = String(absPath || "").replace(/\\/g, "/");
  if (/\/public\/app\/(home|tour)\.html$/.test(f) || /\/index\.html$/.test(f) && !/\/labs\//.test(f)) return "home";
  if (/\/public\/app\/compare\.html$/.test(f)) return "compare";
  if (/\/public\/app\/research\.html$/.test(f) || /\/labs\/lens-score\//.test(f)) return "research";
  if (/\/public\/app\/screener\.html$/.test(f)) return "screener";
  if (/\/public\/app\/watchlist\.html$/.test(f)) return "watchlist";
  if (/\/public\/app\/saved\.html$/.test(f)) return "saved";
  if (/\/public\/learn(\.html$|\/)/.test(f)) return "learn";
  if (/\/public\/pricing\.html$/.test(f)) return "pricing";
  return "";
}

function injectShell(html, tab) {
  html = String(html);
  const isApp = /<meta name="il-app"/i.test(html);
  const isLegacy = !isApp && /id="main-nav"/.test(html) && !/data-il-shell/.test(html);
  if (isLegacy) {
    html = html
      .replace(/<html(\s[^>]*)?>/i, (m, attrs) => {
        attrs = attrs || "";
        if (/\sclass="/i.test(attrs)) return "<html" + attrs.replace(/\sclass="/i, ' class="il-shell-legacy ') + ">";
        return "<html" + attrs + ' class="il-shell-legacy">';
      })
      /* shell.css goes first: it declares the il-shell cascade layer, which
         must be the first layer on the page (see the note in shell.css). */
      .replace(/<head(\s[^>]*)?>/i, m => m + '\n<link rel="stylesheet" href="/app/shell.css">')
      .replace(/<\/head>/i, '<script defer src="/app/shell.js" data-auto data-il-shell></script>\n</head>')
      /* The old bars are retired, not restyled. Older stylesheets pin #main-nav
         with !important rules several ids deep, so it is hidden inline, which
         outranks all of them, and made inert so it cannot take focus. The
         nodes stay in the DOM because older page scripts still look them up. */
      .replace(/<(nav|div)(\s[^>]*\bid="(?:main-nav|mobile-bottom-nav|mobile-more-menu|static-navigation-drawer)"[^>]*)>/gi,
        (m, tag, attrs) => {
          attrs = attrs.replace(/\s(?:style|aria-hidden)="[^"]*"/gi, "");
          return "<" + tag + attrs + ' style="display:none!important" aria-hidden="true" inert>';
        })
      .replace(/<body(\s[^>]*)?>/i, m => m + '\n<il-top id="il-top"></il-top>')
      .replace(/<\/body>/i, '<il-tabbar id="il-bottom"></il-tabbar>\n</body>');
  }
  /* Fill the bar's elements, on app pages and older pages alike. */
  if (/<il-top id="il-top"><\/il-top>/.test(html) || /<il-tabbar id="il-bottom"><\/il-tabbar>/.test(html)) {
    const drawn = shellMarkup.render(tab || "");
    html = html
      .replace('<il-top id="il-top"></il-top>', () => drawn.top)
      .replace('<il-tabbar id="il-bottom"></il-tabbar>', () => drawn.tabs);
  }
  return html;
}

function stampHtml(html, tab) {
  /* Product tokens first, then bundling and stamping.
     The policy pages state the price, the trial length and the provider names.
     Written as literals they drift the moment any of those change - and a
     Terms page quoting a price you no longer charge is the one page where
     being out of date is a legal problem rather than a cosmetic one. They are
     {{TOKENS}} now, resolved here, in the single funnel every page already
     passes through, so no page can ship raw braces and none can go stale. */
  const stamped = injectShell(bundleStyles(renderProductTemplate(String(html))), tab)
    .replace(REPLACE_EXISTING, (_m, lead, url, tail) => `${lead}${url}?v=${STAMP}${tail}`)
    .replace(ADD_MISSING, (_m, lead, url, tail) => `${lead}${url}?v=${STAMP}${tail}`)
    .replace(STAMP_META_IMAGE, (_m, lead, url, tail) => `${lead}${url}?v=${STAMP}${tail}`);
  /* Last, so the stamping passes above cannot version these URLs apart from
     the @font-face src they have to match. */
  return injectFontPreloads(stamped);
}

// The files do not change while the process is running, so read once.
const cache = new Map();
function readStamped(absPath) {
  if (!cache.has(absPath)) cache.set(absPath, stampHtml(fs.readFileSync(absPath, "utf8"), tabForFile(absPath)));
  return cache.get(absPath);
}

function sendPage(res, absPath, status) {
  /* Only if the caller has not already decided. The dev-only LensScore Lab
     sets `no-store` on purpose - it is a prototype that must never be held by
     anything - and overwriting that with the softer no-cache was a real
     regression, caught by the test that asserts it. */
  if (!res.getHeader("Cache-Control")) {
    res.setHeader("Cache-Control", "no-cache, must-revalidate");
  }
  return res.status(status || 200).type("html").send(readStamped(absPath));
}

module.exports = { STAMP, TOOLBAR_FONTS, stampHtml, readStamped, sendPage, injectShell, tabForFile };
