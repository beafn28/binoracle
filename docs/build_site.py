#!/usr/bin/env python3
"""Build the binoracle GitHub Pages site."""
import os, re, shutil, textwrap
import markdown as md

SITE = os.path.join(os.path.dirname(__file__), "site")
DOCS = os.path.dirname(__file__)
ROOT = os.path.dirname(DOCS)

PAGES = []  # Pages are written as custom HTML functions; no markdown-to-HTML conversion needed
# Tutorial is generated inline (no source .md needed)
GEN_PAGES = ["tutorial.html", "tutorial-es.html"]

def _read_project_version():
    """Read the real `version = "x.y.z"` line from pyproject.toml at build time.

    Deliberately not hardcoded: binoracle's docs build has no dependencies
    beyond stdlib + markdown, and tomllib needs Python >=3.11 while this repo
    supports >=3.10, so a small regex is used instead of a TOML parser. If
    pyproject.toml ever changes, the version shown in the wiki footer updates
    automatically the next time this script runs.
    """
    try:
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as f:
            for line in f:
                m = re.match(r'\s*version\s*=\s*"([^"]+)"', line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return "0.0.0"

VERSION = _read_project_version()

# Applied before paint (see shell()'s <head>): reads the saved theme choice
# from localStorage and sets data-theme="light" on <html> before any CSS is
# painted, so there's no dark->light flash on load. Also defines the toggle
# function the nav button's onclick calls, and keeps the choice in
# localStorage so it persists across visits.
THEME_SCRIPT = """<script>
(function(){
  try {
    if (localStorage.getItem('binoracle-theme') === 'light') {
      document.documentElement.setAttribute('data-theme', 'light');
    }
  } catch (e) {}
  window.__toggleTheme = function(){
    try {
      var isLight = document.documentElement.getAttribute('data-theme') === 'light';
      if (isLight) {
        document.documentElement.removeAttribute('data-theme');
        localStorage.setItem('binoracle-theme', 'dark');
      } else {
        document.documentElement.setAttribute('data-theme', 'light');
        localStorage.setItem('binoracle-theme', 'light');
      }
    } catch (e) {}
  };
})();
</script>"""

# ---------------------------------------------------------------------------
# Inline SVG icons (Lucide-style, 20x20)
# ---------------------------------------------------------------------------
ICONS = {
    "shield": '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    "cpu":    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/></svg>',
    "server": '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>',
    "lock":   '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    "terminal": '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
    "package":  '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="16.5" y1="9.4" x2="7.5" y2="4.21"/><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>',
    "github":   '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0 0 22 12.017C22 6.484 17.522 2 12 2z"/></svg>',
    "book":     '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>',
    "zap":      '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    "search":   '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
    "arrow-right": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>',
    "check":    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
    "layers":   '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>',
    "panel-left": '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/></svg>',
    "sun":    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>',
    "moon":   '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
}

def ico(name, cls=""):
    svg = ICONS.get(name, "")
    if cls:
        svg = svg.replace("<svg ", f'<svg class="{cls}" ', 1)
    return svg

# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------
CSS = """
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500;600;700&display=swap');

/* ---------------------------------------------------------------------------
   binoracle docs: "signal" theme.
   The identity is built around the existing crystal-ball logo mark: a dark
   ink-navy instrument housing, a cyan scan/glow ring as the primary signal
   color, and amber as the secondary/alert tone (both already present in
   assets/logo.svg). Headings run in Space Grotesk (geometric, schematic),
   body copy in Inter, and anything resembling data/code/numbers in IBM Plex
   Mono, echoing the logo's own monospace "bin0racle" readout. Deliberately
   not a GitHub-dark clone (no blue-gray GitHub palette) and not a green-on-
   black terminal cliché.
--------------------------------------------------------------------------- */
:root {
  --bg:    #080b12;
  --bg2:   #0c1019;
  --surf:  #10151f;
  --surf2: #171d2a;
  --brd:   #232b3b;
  --brd2:  #2d3649;
  --tx:    #e4e8f1;
  --muted: #8992a8;
  --acc:   #00c2e0;
  --acc2:  #0a8fb0;
  --acc-ink: #04141a;
  --amb:   #ff9f3c;
  --amb2:  #d9800f;
  --pur:   #a98cff;
  --grn:   #4fd999;
  --yel:   #ff9f3c;
  --red:   #ff6b5e;
  --code:  #7fe6c9;
  --nav-bg: rgba(8,11,18,.88);
  --hover-tint: rgba(255,255,255,.02);
  --r:     8px;
  --r-lg:  14px;
  --nav-h: 60px;
  --sb-w:  258px;
  --font-head: 'Space Grotesk', 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  --font-body: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
  --font-mono: 'IBM Plex Mono', 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace;
  font-size: 16px;
}
/* ── Light theme ───────────────────────────────────────────
   Opt-in via the nav theme toggle (sets data-theme="light" on <html>,
   persisted in localStorage -- see THEME_SCRIPT). Dark stays the default
   identity; this just overrides the same variable set with a palette that
   keeps the same cyan/amber signal colors, darkened enough for AA contrast
   on light surfaces instead of the dark-bg-tuned values above. */
:root[data-theme="light"] {
  --bg:    #f5f7fa;
  --bg2:   #eef1f6;
  --surf:  #ffffff;
  --surf2: #eef1f6;
  --brd:   #dde2ea;
  --brd2:  #c7cedb;
  --tx:    #151a24;
  --muted: #5b6577;
  --acc:   #0a7f99;
  --acc2:  #075a6c;
  --acc-ink: #ffffff;
  --amb:   #a85d00;
  --amb2:  #7a4300;
  --pur:   #6a45c7;
  --grn:   #1f8f5c;
  --yel:   #a85d00;
  --red:   #c43d33;
  --code:  #0d6b4e;
  --nav-bg: rgba(255,255,255,.86);
  --hover-tint: rgba(10,20,35,.04);
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html { scroll-behavior: smooth; scroll-padding-top: calc(var(--nav-h) + 16px); }
::selection { background: rgba(0,194,224,.28); color: var(--tx); }
body {
  background: var(--bg);
  color: var(--tx);
  font-family: var(--font-body);
  line-height: 1.65;
  min-height: 100vh;
  padding-top: var(--nav-h);
}
:focus-visible { outline: 2px solid var(--acc); outline-offset: 2px; }

/* ── Top nav ───────────────────────────────────────────── */
.nav {
  position: fixed; top: 0; left: 0; right: 0; z-index: 100;
  height: var(--nav-h);
  background: var(--nav-bg); backdrop-filter: blur(14px) saturate(140%);
  border-bottom: 1px solid var(--brd);
  display: grid; grid-template-columns: auto auto 1fr auto; align-items: center; gap: 16px;
  padding: 0 22px;
}
/* Sidebar/page-TOC show-hide controls, integrated into the nav bar itself (left = site
   nav, right = page TOC, next to the other utility icons) -- the conventional placement
   on documentation sites, instead of a separate floating row below the nav. */
.nav-toggle-btn {
  display: flex; align-items: center; justify-content: center;
  background: none; border: 1px solid var(--brd); border-radius: 8px;
  color: var(--muted); cursor: pointer; padding: 7px;
  transition: color .15s, border-color .15s, background .15s;
}
.nav-toggle-btn svg { width: 18px; height: 18px; display: block; }
.nav-toggle-btn:hover { color: var(--tx); border-color: var(--acc); background: var(--surf2); }
/* Light/dark theme toggle, next to the EN/ES language toggle. Both icons live
   in the DOM at all times (no re-render needed on click); CSS swaps which one
   is visible from the data-theme attribute THEME_SCRIPT sets on <html>, so the
   button always shows the theme a click would switch *to*: a sun while dark
   (click for light), a moon while light (click for dark). */
.nav-theme-toggle { position: relative; }
.theme-ico { display: none; align-items: center; justify-content: center; }
.theme-ico svg { width: 18px; height: 18px; display: block; }
:root:not([data-theme="light"]) .theme-ico-sun { display: flex; }
:root[data-theme="light"] .theme-ico-moon { display: flex; }
.nav-brand {
  display: flex; align-items: center; gap: 10px;
  font-family: var(--font-mono); font-weight: 700; font-size: 15px;
  letter-spacing: .01em; color: var(--tx);
  text-decoration: none; white-space: nowrap; flex-shrink: 0;
  margin-right: 22px;
}
.nav-brand img { width: 26px; height: 29px; display: block; }
.nav-brand:hover { color: var(--acc); }
.nav-links {
  display: flex; align-items: center; gap: 2px; flex-shrink: 0;
  justify-self: center;
}
.nav-right {
  display: flex; align-items: center; gap: 14px; justify-self: end;
}
.nav-links a {
  color: var(--muted); text-decoration: none; font-size: 14px; font-weight: 500;
  padding: 7px 13px; border-radius: 999px;
  transition: color .15s, background .15s;
  white-space: nowrap;
}
.nav-links a:hover { color: var(--tx); background: var(--surf2); }
.nav-links a.active { color: var(--acc); background: rgba(0,194,224,.1); }

/* Search */
.nav-search-wrap {
  position: relative; display: flex; align-items: center;
  width: 240px;
}
.s-ico {
  position: absolute; left: 11px; color: var(--muted);
  display: flex; pointer-events: none;
}
#nav-search-input {
  width: 100%; background: var(--surf); border: 1px solid var(--brd);
  border-radius: 999px; color: var(--tx);
  font-size: 13px; padding: 7px 68px 7px 34px;
  outline: none; transition: border-color .15s, background .15s;
}
#nav-search-input:focus { border-color: var(--acc); background: var(--surf2); }
#nav-search-input::placeholder { color: var(--muted); }
.s-kbd {
  position: absolute; right: 8px; display: flex; gap: 2px;
  pointer-events: none;
}
.s-kbd kbd, kbd {
  background: var(--surf2); border: 1px solid var(--brd2);
  border-radius: 4px; padding: 1px 5px;
  font-size: 11px; font-family: var(--font-mono); color: var(--muted);
}
#search-results {
  display: none; position: absolute; top: calc(100% + 8px); left: 0;
  width: 340px; background: var(--surf2); border: 1px solid var(--brd2);
  border-radius: var(--r-lg); overflow: hidden;
  box-shadow: 0 16px 40px rgba(0,0,0,.55); z-index: 200;
}
#search-results.open { display: block; }
.sr-header {
  padding: 9px 14px; font-size: 11px; font-weight: 700;
  text-transform: uppercase; letter-spacing: .08em; color: var(--acc);
  border-bottom: 1px solid var(--brd);
}
.sr-item {
  display: flex; align-items: center; gap: 10px;
  padding: 10px 14px; text-decoration: none; color: var(--tx);
  transition: background .1s;
}
.sr-item:hover, .sr-item.active { background: rgba(0,194,224,.08); }
.sr-icon { color: var(--muted); flex-shrink: 0; display: flex; }
.sr-title { font-size: 13px; font-weight: 500; }
.sr-tags { font-size: 11px; color: var(--muted); margin-top: 1px; }
.sr-enter { color: var(--muted); font-size: 13px; margin-left: auto; flex-shrink: 0; }
.sr-footer {
  display: flex; gap: 16px; padding: 8px 14px;
  border-top: 1px solid var(--brd); font-size: 11px; color: var(--muted);
}
.sr-footer span { display: flex; align-items: center; gap: 4px; }
.sr-empty { padding: 16px 14px; font-size: 13px; color: var(--muted); }
mark { background: rgba(255,159,60,.25); color: var(--amb); border-radius: 2px; }

.nav-lang {
  display: flex; align-items: center; gap: 6px; margin-left: 14px;
  font-size: 13px; flex-shrink: 0; font-family: var(--font-mono);
}
.nav-lang span { color: var(--tx); font-weight: 600; }
.nav-lang a { color: var(--muted); text-decoration: none; }
.nav-lang a:hover { color: var(--acc); }
.nav-gh {
  display: flex; align-items: center; gap: 7px; margin-left: 14px;
  color: var(--muted); text-decoration: none; font-size: 14px; font-weight: 500;
  padding: 7px 14px; border: 1px solid var(--brd); border-radius: 999px;
  transition: color .15s, border-color .15s; flex-shrink: 0;
}
.nav-gh:hover { color: var(--tx); border-color: var(--acc); }

/* ── Doc layout ────────────────────────────────────────── */
.doc-layout {
  display: flex; min-height: calc(100vh - var(--nav-h));
}

/* Visual column order (nav | content | page TOC) is set here with `order`,
   independent of HTML source order -- wiki_sidebar() emits the nav aside and
   the TOC aside back-to-back as one string ahead of <main>, so every page
   function that embeds {wiki_sidebar(...)} right before <main> keeps working
   unchanged; only the CSS decides where each one actually renders. */
.doc-sidebar { order: 1; }
.doc-content { order: 2; }
.doc-toc { order: 3; }

/* ── Sidebar ───────────────────────────────────────────── */
.doc-sidebar {
  width: var(--sb-w); flex-shrink: 0;
  position: sticky; top: var(--nav-h);
  height: calc(100vh - var(--nav-h)); overflow-y: auto;
  padding: 28px 0 40px;
  border-right: 1px solid var(--brd);
  scrollbar-width: thin; scrollbar-color: var(--brd2) transparent;
}
/* Right-hand "On this page" column: narrower than the nav sidebar, border on
   the other side, hidden below a width where it would crowd the content
   (matches typical docs-site breakpoints; nav + content keep working fine
   alone at that width). */
.doc-toc {
  width: 220px; flex-shrink: 0;
  position: sticky; top: var(--nav-h);
  height: calc(100vh - var(--nav-h)); overflow-y: auto;
  padding: 28px 0 40px;
  border-left: 1px solid var(--brd);
  scrollbar-width: thin; scrollbar-color: var(--brd2) transparent;
}
.doc-toc a {
  display: block; padding: 6px 22px;
  font-size: 13px; color: var(--muted); text-decoration: none;
  border-left: 2px solid transparent;
  transition: color .15s, border-color .15s, background .15s;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.doc-toc a:hover { color: var(--tx); background: var(--hover-tint); }
.doc-toc a.toc-sub {
  padding-left: 34px; font-size: 12px; color: var(--muted); opacity: .82;
  position: relative;
}
.doc-toc a.toc-sub::before {
  content: ''; position: absolute; left: 22px; top: 0; bottom: 0;
  width: 1px; background: var(--brd2);
}
.doc-toc-header {
  display: flex; align-items: center; justify-content: space-between;
  padding-right: 14px;
}
/* Collapsed means gone, not shrunk: a reader who hits "hide" gets the full
   width back, not a thin header strip still eating a column. .nav-toggle-left
   in the nav bar is the only way back in once hidden (the page-TOC column
   has no collapse control -- removed per explicit request). */
.doc-sidebar.collapsed { display: none; }
/* Same collapse treatment for the left nav sidebar -- a reader who just wants
   the page content can hide it entirely too. */
.doc-sidebar-header {
  display: flex; align-items: center; justify-content: space-between;
  padding-right: 14px;
}
@media (max-width: 1280px) {
  .doc-toc { display: none; }
}
.doc-sidebar a {
  display: block; padding: 6px 22px;
  font-size: 13.5px; color: var(--muted); text-decoration: none;
  border-left: 2px solid transparent;
  transition: color .15s, border-color .15s, background .15s;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.doc-sidebar a:hover { color: var(--tx); background: var(--hover-tint); }
.doc-sidebar a.active {
  color: var(--acc); border-left-color: var(--acc); font-weight: 500;
  background: rgba(0,194,224,.07);
}
/* Sub-item of a page's in-page TOC (e.g. "How it works" under "CVE Engine") --
   a thin connecting rule + indentation reads as hierarchy without a literal
   arrow glyph. */
.doc-sidebar a.toc-sub {
  padding-left: 34px; font-size: 12.5px; color: var(--muted); opacity: .82;
  position: relative;
}
.doc-sidebar a.toc-sub::before {
  content: ''; position: absolute; left: 22px; top: 0; bottom: 0;
  width: 1px; background: var(--brd2);
}
.doc-sidebar a.toc-sub:hover { opacity: 1; }
.doc-sidebar a.toc-sub.active { opacity: 1; }
.sidebar-section {
  padding: 18px 22px 7px;
  font-family: var(--font-mono);
  font-size: 10.5px; font-weight: 600; text-transform: uppercase;
  letter-spacing: .1em; color: var(--acc); opacity: .85;
}
/* Sub-heading inside the Navigation block: groups pages (Start here,
   Reference, Deep dives, Project, Language) instead of one long flat
   list of 15+ links. Lighter than .sidebar-section since it's a second
   level, not a new top-level block. */
.sidebar-group {
  padding: 12px 22px 4px;
  font-size: 10px; font-weight: 600; text-transform: uppercase;
  letter-spacing: .08em; color: var(--muted); opacity: .65;
}
.sidebar-sep {
  border: none; border-top: 1px solid var(--brd);
  margin: 12px 22px;
}

/* ── Main content ──────────────────────────────────────── */
.doc-content {
  flex: 1; min-width: 0;
  padding: 40px 48px 90px;
  max-width: 920px;
}
.doc-content h1 {
  font-family: var(--font-head);
  font-size: 2.1rem; font-weight: 700; line-height: 1.2;
  letter-spacing: -.01em;
  color: var(--tx); margin-bottom: 12px;
  padding-bottom: 16px; border-bottom: 1px solid var(--brd);
}
.doc-content h2 {
  font-family: var(--font-head);
  font-size: 1.4rem; font-weight: 600; color: var(--tx);
  letter-spacing: -.005em;
  margin: 44px 0 14px; padding-bottom: 9px;
  border-bottom: 1px solid var(--brd);
}
.doc-content h3 {
  font-family: var(--font-head);
  font-size: 1.12rem; font-weight: 600; color: var(--tx);
  margin: 30px 0 10px;
}
.doc-content h4 {
  font-weight: 700; color: var(--acc);
  margin: 22px 0 8px; text-transform: uppercase;
  letter-spacing: .07em; font-size: 11px;
}
.doc-content p { margin-bottom: 14px; color: var(--tx); }
.doc-content ul, .doc-content ol {
  margin: 0 0 14px 20px;
}
.doc-content li { margin-bottom: 6px; }
.doc-content a:not(.btn) { color: var(--acc); text-decoration: none; }
.doc-content a:not(.btn):hover { text-decoration: underline; }

/* ── Breadcrumbs ───────────────────────────────────────── */
.breadcrumbs {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  margin-bottom: 14px;
  font-family: var(--font-mono); font-size: 12.5px; color: var(--muted);
}
.breadcrumbs a { color: var(--muted); text-decoration: none; }
.breadcrumbs a:hover { color: var(--acc); text-decoration: underline; }
.breadcrumbs .crumb-sep { color: var(--brd2); }
.breadcrumbs .crumb-group { color: var(--muted); }
.breadcrumbs .crumb-current { color: var(--tx); font-weight: 500; }
.page-lead {
  font-size: 1.08rem; color: var(--muted);
  margin-bottom: 28px; line-height: 1.65;
}

/* ── Hero (landing pages) ──────────────────────────────── */
.hero {
  position: relative; overflow: hidden;
  padding: 34px 38px 30px; margin: 0 0 30px;
  border: 1px solid var(--brd); border-radius: var(--r-lg);
  background: var(--surf);
}
.hero-eyebrow {
  position: relative; display: inline-flex; align-items: center; gap: 8px;
  font-family: var(--font-mono);
  font-size: 11.5px; font-weight: 600; letter-spacing: .08em; text-transform: uppercase;
  color: var(--acc); background: rgba(0,194,224,.08);
  border: 1px solid rgba(0,194,224,.28); padding: 5px 14px; border-radius: 999px;
  margin-bottom: 18px;
}
.hero h1 { position: relative; border-bottom: none; padding-bottom: 0; margin-bottom: 10px; }
.hero .page-lead { position: relative; max-width: 660px; margin-bottom: 8px; }
.hero-actions {
  position: relative; display: flex; gap: 12px; flex-wrap: wrap;
  margin: 20px 0 28px;
}
.hero .doc-metrics { position: relative; margin-bottom: 2px; }

.btn {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 10px 20px; border-radius: 999px;
  font-size: 14px; font-weight: 600; font-family: var(--font-body);
  text-decoration: none !important; border: 1px solid transparent;
  transition: transform .15s, box-shadow .15s, border-color .15s, color .15s, background .15s;
}
.btn svg { width: 16px; height: 16px; flex-shrink: 0; }
.btn-primary {
  background: var(--acc);
  color: var(--acc-ink);
}
.btn-primary:hover { background: var(--acc2); transform: translateY(-1px); }
.btn-ghost {
  background: transparent; border-color: var(--brd2); color: var(--tx);
}
.btn-ghost:hover { border-color: var(--acc); color: var(--acc); }

/* ── Metrics ───────────────────────────────────────────── */
.doc-metrics {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(130px, 1fr));
  gap: 10px; margin: 24px 0;
}
.doc-metric {
  background: var(--surf2); border: 1px solid var(--brd);
  border-top: 2px solid var(--acc);
  border-radius: var(--r); padding: 16px;
  text-align: center;
}
.metric-value {
  font-family: var(--font-mono);
  font-size: 1.7rem; font-weight: 700; color: var(--acc);
  line-height: 1; font-variant-numeric: tabular-nums;
}
.metric-label {
  font-size: 11.5px; color: var(--muted); margin-top: 6px;
  text-transform: uppercase; letter-spacing: .05em;
}

/* ── Callouts ──────────────────────────────────────────── */
.doc-callout {
  border: 1px solid var(--brd); border-left: 3px solid var(--brd2);
  border-radius: 0 var(--r) var(--r) 0;
  background: var(--surf); padding: 14px 18px;
  margin: 20px 0; font-size: 14px; line-height: 1.6;
}
.doc-callout.tip    { border-left-color: var(--grn); background: rgba(79,217,153,.06); }
.doc-callout.danger { border-left-color: var(--red); background: rgba(255,107,94,.07); }
.doc-callout.info   { border-left-color: var(--acc); background: rgba(0,194,224,.06); }
.doc-callout.warning{ border-left-color: var(--amb); background: rgba(255,159,60,.07); }
.doc-callout strong { color: var(--tx); }

/* ── Code ──────────────────────────────────────────────── */
pre {
  position: relative;
  background: var(--surf2); border: 1px solid var(--brd);
  border-radius: var(--r-lg); padding: 16px 18px;
  overflow-x: auto; margin: 16px 0;
  font-family: var(--font-mono);
  font-size: 13px; line-height: 1.7; color: var(--code);
}
pre:not(.doc-pipeline) {
  padding-top: 36px;
}
pre:not(.doc-pipeline)::before {
  content: ''; position: absolute; top: 15px; left: 17px;
  width: 8px; height: 8px; border-radius: 50%;
  background: var(--brd2);
  box-shadow: 15px 0 0 var(--brd2), 30px 0 0 var(--brd2);
  opacity: .8;
}
pre.doc-pipeline {
  color: var(--muted); font-size: 12px; line-height: 1.8;
  border-style: dashed;
}
code {
  font-family: var(--font-mono);
  font-size: .875em; color: var(--code);
  background: var(--surf2); border: 1px solid var(--brd);
  border-radius: 4px; padding: 1px 6px;
  overflow-wrap: break-word;
}
pre code { background: none; border: none; padding: 0; font-size: inherit; }

/* ── Tables ────────────────────────────────────────────── */
.table-wrap { margin: 18px 0; overflow-x: auto; }
table {
  width: 100%; border-collapse: collapse;
  margin: 16px 0; font-size: 14px;
  border: 1px solid var(--brd); border-radius: var(--r-lg);
  overflow: hidden; display: block; overflow-x: auto;
}
.table-wrap table { margin: 0; }
th {
  background: var(--surf2); color: var(--acc);
  font-size: 11px; font-weight: 700; text-transform: uppercase;
  letter-spacing: .07em; padding: 11px 14px; text-align: left;
  border-bottom: 1px solid var(--brd);
}
td {
  padding: 11px 14px; border-bottom: 1px solid var(--brd);
  vertical-align: middle;
}
tr:last-child td { border-bottom: none; }
tr:hover td { background: rgba(0,194,224,.03); }
.cmp-yes  { color: var(--grn); font-weight: 600; }
.cmp-no   { color: var(--muted); }
.cmp-partial { color: var(--amb); font-weight: 500; }

/* ── Two-column ────────────────────────────────────────── */
.doc-two-col {
  display: grid; grid-template-columns: 1fr 1fr;
  gap: 20px; margin: 20px 0;
}
.doc-two-col > div {
  background: var(--surf); border: 1px solid var(--brd);
  border-radius: var(--r-lg); padding: 20px 22px;
  /* Grid items default to min-width:auto, which uses the content's intrinsic
     (max-content) width as a floor -- so a long unbroken <pre> line inside
     (e.g. index.html's "Binary RE Pipeline" column) was pushing this column
     wider than its 1fr track and overflowing the page horizontally at
     narrower viewports, even though the <pre> itself has overflow-x:auto.
     min-width:0 lets the track (and this box) actually shrink to it. */
  min-width: 0;
}
.doc-two-col > div > h4:first-child { margin-top: 0; }
@media (max-width: 700px) {
  .doc-two-col { grid-template-columns: 1fr; }
}

/* ── Details / summary ─────────────────────────────────── */
details {
  background: var(--surf); border: 1px solid var(--brd);
  border-radius: var(--r-lg); margin: 16px 0; overflow: hidden;
}
summary {
  padding: 12px 16px; cursor: pointer; font-weight: 600;
  font-size: 14px; color: var(--acc); list-style: none;
  user-select: none;
}
summary::-webkit-details-marker { display: none; }
summary::before {
  content: '▶'; display: inline-block; margin-right: 8px;
  font-size: 10px; transition: transform .2s; color: var(--amb);
}
details[open] summary::before { transform: rotate(90deg); }
details > *:not(summary) { padding: 0 16px 16px; }

/* ── Roadmap cards ─────────────────────────────────────── */
.rm-principles { display: flex; flex-direction: column; gap: 10px; margin: 20px 0; }
.rm-principle {
  background: var(--surf); border: 1px solid var(--brd); border-left: 3px solid var(--acc);
  border-radius: 0 var(--r) var(--r) 0; padding: 14px 18px;
  font-size: 14px; line-height: 1.6; color: var(--tx);
}
.rm-principle strong { color: var(--acc); }
.rm-effort-legend {
  display: flex; gap: 22px; flex-wrap: wrap; align-items: center;
  margin: 6px 0 22px; font-size: 13px; color: var(--muted);
}
.rm-effort-legend span { display: flex; align-items: center; gap: 8px; }
.rm-card {
  background: var(--surf); border: 1px solid var(--brd);
  border-radius: var(--r-lg); margin: 16px 0; overflow: hidden;
}
.rm-card-header {
  display: flex; align-items: center; gap: 12px;
  padding: 14px 20px; border-bottom: 1px solid var(--brd);
  background: var(--surf2);
}
.rm-card-title { font-family: var(--font-head); font-weight: 600; font-size: 15px; color: var(--tx); }
.rm-badge {
  font-family: var(--font-mono);
  font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em;
  padding: 3px 11px; border-radius: 999px; white-space: nowrap; flex-shrink: 0;
}
.rm-badge.version { background: rgba(0,194,224,.12); color: var(--acc); border: 1px solid rgba(0,194,224,.32); }
.rm-badge.ongoing { background: rgba(255,159,60,.12); color: var(--amb); border: 1px solid rgba(255,159,60,.32); }
.rm-badge.scope   { background: rgba(137,146,168,.1); color: var(--muted); border: 1px solid var(--brd2); }
.rm-card-body { padding: 16px 20px 20px; }
.rm-desc { color: var(--muted); font-size: 14px; margin-bottom: 14px; line-height: 1.6; }
.rm-items {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
  gap: 8px;
}
.rm-item {
  display: flex; align-items: center; gap: 10px; padding: 9px 12px;
  background: var(--bg2); border: 1px solid var(--brd); border-radius: 8px;
  font-size: 13px;
}
.rm-item-effort {
  font-family: var(--font-mono);
  font-size: 10px; font-weight: 700; width: 20px; height: 20px;
  display: flex; align-items: center; justify-content: center;
  border-radius: 5px; flex-shrink: 0;
}
.rm-eff-s { background: rgba(79,217,153,.15); color: var(--grn); }
.rm-eff-m { background: rgba(255,159,60,.15); color: var(--amb); }
.rm-eff-l { background: rgba(255,107,94,.15); color: var(--red); }
.rm-item-name { color: var(--tx); }

/* ── Footer ────────────────────────────────────────────── */
footer {
  border-top: 1px solid var(--brd);
  background: var(--surf);
  margin-top: 40px;
}
.footer {
  max-width: 1200px; margin: 0 auto;
  padding: 24px 48px;
  display: flex; align-items: center; justify-content: space-between;
  gap: 20px; flex-wrap: wrap;
  font-size: 13px; color: var(--muted);
}
.footer-links {
  display: flex; gap: 20px;
}
.footer-links a { color: var(--muted); text-decoration: none; }
.footer-links a:hover { color: var(--acc); }
.footer-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.footer-version {
  font-family: var(--font-mono); font-size: 11px; font-weight: 600;
  color: var(--acc); background: var(--surf2); border: 1px solid var(--brd2);
  border-radius: 999px; padding: 2px 9px; letter-spacing: .02em;
}

/* ── Responsive ────────────────────────────────────────── */
@media (max-width: 900px) {
  .doc-sidebar { display: none; }
  .doc-content { padding: 24px 20px 60px; }
  .nav-search-wrap { width: 160px; }
  .hero { padding: 26px 22px 24px; }
}
/* The two nav-integrated toggle buttons need the room text nav-links and the
   GitHub label were taking; measured live across the whole range (not just a
   couple of common breakpoints) with real rendered box widths -- this one
   needs to be wider than the 900px content-layout breakpoint above it, or a
   ~910-960px window still overflows by ~5-65px. */
@media (max-width: 1000px) {
  .nav-links { display: none; }
  .nav-gh span { display: none; }
}
@media (max-width: 600px) {
  .doc-metrics { grid-template-columns: repeat(2, 1fr); }
  .footer { padding: 20px 16px; }
  .hero-actions { flex-direction: column; align-items: stretch; }
  .hero-actions .btn { justify-content: center; }
}
/* Below ~600px (nav-links/GitHub-label already hidden above 900px, but the
   icon-only GitHub button + language toggle + full-size search box + the two
   sidebar/TOC toggle buttons still don't fit next to the brand on narrower
   phones/small windows); shrink the search box further and tighten the
   gaps/paddings so nothing is pushed past the right edge of the viewport. */
@media (max-width: 600px) {
  .nav { padding: 0 10px; gap: 6px; }
  .nav-right { gap: 6px; }
  .nav-search-wrap { width: 76px; }
  #nav-search-input { padding-right: 10px; }
  .s-kbd { display: none; }
  .nav-lang { margin-left: 0; }
  .nav-gh { margin-left: 0; padding: 7px 10px; }
  .nav-brand { margin-right: 8px; }
  .nav-toggle-btn { padding: 6px; }
}
/* Very narrow phones (iPhone SE and similar, ~360-375px): even after every other
   squeeze above, the "binoracle" wordmark next to the logo + both toggle
   buttons + icon-only search/lang/GitHub still don't fit. Drop the wordmark
   text, keep just the logo glyph -- still a recognizable, clickable brand
   link home, just without the text that no longer has room. */
@media (max-width: 390px) {
  .nav-brand span { display: none; }
  .nav-brand { margin-right: 0; gap: 0; }
}
"""

_TEMPLATE = """<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} - bin0racle docs</title>
<style>
:root {{ --bg:#0e1116; --panel:#151a21; --line:#242b34; --tx:#e6e9ee; --mut:#8b97a6; --acc:#6f9bff;
        --code:#0b0f14; --codetx:#7ee2b8; }}
@media (prefers-color-scheme: light) {{
  :root {{ --bg:#f6f7f9; --panel:#fff; --line:#e5e7eb; --tx:#1c2024; --mut:#6b7280; --acc:#3757e0;
          --code:#f1f3f5; --codetx:#0b3d2e; }}
}}
* {{ box-sizing: border-box; }}
body {{ margin:0; background:var(--bg); color:var(--tx); font-family:-apple-system,system-ui,
       Segoe UI,Roboto,sans-serif; display:flex; min-height:100vh; }}
nav {{ width:220px; flex:0 0 220px; background:var(--panel); border-right:1px solid var(--line);
      padding:20px 14px; position:sticky; top:0; height:100vh; overflow-y:auto; }}
nav a {{ display:block; padding:8px 10px; border-radius:6px; color:var(--tx); text-decoration:none;
        font-size:14px; margin-bottom:2px; }}
nav a.active {{ background:var(--acc); color:#fff; }}
nav a:hover:not(.active) {{ background:var(--line); }}
nav .brand {{ font-weight:700; font-size:16px; margin-bottom:16px; color:var(--acc); }}
main {{ flex:1; padding:32px 40px; max-width:900px; }}
h1, h2, h3 {{ color:var(--tx); }}
h1 {{ border-bottom:1px solid var(--line); padding-bottom:10px; }}
code {{ background:var(--code); color:var(--codetx); padding:2px 5px; border-radius:4px;
       font-size:0.9em; }}
pre {{ background:var(--code); color:var(--codetx); padding:14px; border-radius:8px;
      overflow-x:auto; line-height:1.5; }}
pre code {{ background:none; padding:0; }}
a {{ color:var(--acc); }}
table {{ border-collapse:collapse; width:100%; margin:12px 0; }}
th, td {{ border:1px solid var(--line); padding:6px 10px; text-align:left; font-size:0.92em; }}
blockquote {{ border-left:3px solid var(--acc); margin:12px 0; padding:4px 14px; color:var(--mut); }}
</style>
</head>
<body>
<nav>
  <div class="brand"><img src="assets/logo.svg" alt="bin0racle" width="64" height="70" style="display:block;margin:0 auto 10px;"><span style="display:block;text-align:center;">bin0racle docs</span></div>
  {navlinks}
</nav>
<main>
{body}
</main>
</body>
</html>
"""

# ---------------------------------------------------------------------------
# HTML building blocks
# ---------------------------------------------------------------------------
SEARCH_INDEX = [
    ("Home", "index.html", ["cve", "binary", "re", "exploit", "install", "quick start", "pipeline", "overview"]),
    ("Docs (ES)", "index-es.html", ["instalacion", "motor cve", "binario", "informes", "mcp", "configuracion"]),
    ("Tutorial (EN)", "tutorial.html", ["tutorial", "step by step", "configure", "binary re", "reports"]),
    ("Tutorial (ES)", "tutorial-es.html", ["tutorial", "paso a paso", "configurar", "binario", "informes"]),
    ("Roadmap", "roadmap.html", ["roadmap", "v0.2", "v0.3", "v0.4", "v0.5", "features", "planned"]),
    ("Architecture", "architecture.html", ["architecture", "components", "cli", "workflows", "oracles", "mcp server", "store", "diagrama"]),
    ("CVE Chains", "cve-chains.html", ["cve chain", "multi-cve", "cadena", "exploit chain", "rce", "cve-chain"]),
    ("CVE Results", "cve-results.html", ["cve results", "verified", "not confirmed", "blockers", "corpus", "benchmark"]),
    ("Firmware Analysis", "firmware.html", ["firmware", "embedded", "flash", "squashfs", "binwalk", "iot", "layers"]),
    ("Kernel Exploits", "kernel-exploits.html", ["kernel", "exploit", "ret2usr", "smep", "kaslr", "lpe", "privilege escalation", "lkm"]),
    ("LoRA Fine-tuning", "finetune.html", ["finetune", "lora", "sft", "dataset", "jsonl", "training", "model", "fine-tuning"]),
    ("MCP Tools Reference", "mcp-tools.html", ["mcp", "tools", "claude desktop", "vscode", "server", "api", "tools reference"]),
    ("Getting Started", "getting-started.html", ["install", "requirements", "ollama", "first run", "quickstart", "setup"]),
    ("Reference", "reference.html", ["environment variables", "env vars", "binoracle_", "config", "flags"]),
    ("Deployment", "deployment.html", ["deploy", "ci", "ci/cd", "github actions", "docker", "operations"]),
    ("Contributing", "contributing.html", ["contribute", "repo structure", "tests", "pytest", "dev setup"]),
    ("Troubleshooting", "troubleshooting.html", ["faq", "troubleshooting", "bugs", "false positive", "common issues"]),
    ("Security Model", "security.html", ["security", "isolation", "docker network none", "sandbox", "authorized use", "data", "privacy", "verified", "false positives"]),
    ("FAQ", "faq.html", ["faq", "frequently asked questions", "paid", "api key", "docker", "windows", "mac", "linux", "mcp", "cve-chain"]),
    ("Changelog", "changelog.html", ["changelog", "history", "recent changes", "commits"]),
    ("Primeros Pasos (ES)", "getting-started-es.html", ["instalar", "requisitos", "ollama", "primera ejecucion", "configuracion"]),
    ("Referencia (ES)", "reference-es.html", ["variables de entorno", "env vars", "binoracle_", "configuracion", "flags"]),
    ("Despliegue (ES)", "deployment-es.html", ["despliegue", "ci", "ci/cd", "github actions", "docker", "operacion"]),
    ("Contribuir (ES)", "contributing-es.html", ["contribuir", "estructura del repo", "tests", "pytest", "configuracion dev"]),
    ("Solución de Problemas (ES)", "troubleshooting-es.html", ["faq", "problemas", "bugs", "falso positivo", "problemas comunes"]),
    ("Changelog (ES)", "changelog-es.html", ["changelog", "historial", "cambios recientes", "commits"]),
    ("Hoja de Ruta (ES)", "roadmap-es.html", ["roadmap", "hoja de ruta", "v0.2", "v0.3", "v0.4", "v0.5", "planeado"]),
    ("Arquitectura (ES)", "architecture-es.html", ["arquitectura", "componentes", "cli", "workflows", "oraculos", "servidor mcp", "diagrama"]),
    ("Cadenas de CVEs (ES)", "cve-chains-es.html", ["cadena de cve", "multi-cve", "cadena", "cadena de exploit", "rce", "cve-chain"]),
    ("Resultados de CVEs (ES)", "cve-results-es.html", ["resultados de cve", "verificado", "no confirmado", "bloqueadores", "corpus", "benchmark"]),
    ("Análisis de firmware (ES)", "firmware-es.html", ["firmware", "embebido", "flash", "squashfs", "binwalk", "iot", "capas"]),
    ("Exploits de kernel (ES)", "kernel-exploits-es.html", ["kernel", "exploit", "ret2usr", "smep", "kaslr", "lpe", "escalada de privilegios"]),
    ("Fine-tuning LoRA (ES)", "finetune-es.html", ["finetune", "lora", "sft", "dataset", "jsonl", "entrenamiento", "modelo", "fine-tuning"]),
    ("Herramientas MCP (ES)", "mcp-tools-es.html", ["mcp", "herramientas", "claude desktop", "vscode", "servidor", "api"]),
    ("Interfaz Web (ES)", "web-ui-es.html", ["interfaz web", "web ui", "laboratorio de binarios", "exploit dev", "logs en vivo"]),
    ("Modelo de seguridad (ES)", "security-es.html", ["seguridad", "aislamiento", "docker network none", "sandbox", "uso autorizado", "datos", "privacidad", "verificado", "falsos positivos"]),
    ("Preguntas Frecuentes (ES)", "faq-es.html", ["faq", "preguntas frecuentes", "pago", "api key", "docker", "windows", "mac", "linux", "mcp", "cve-chain"]),
]

def nav(current="index", lang_other=None):
    # "Docs" used to point at index-es.html, the exact same home page in Spanish.
    # That's not a separate section, it's the language switch (already handled by
    # lang_html below) wearing a confusing label. Removed; Home/Tutorial/Roadmap
    # are the only real top-level sections.
    #
    # These three links used to be hardcoded to the EN filenames regardless of which
    # language page they render on, so clicking "Tutorial"/"Roadmap"/the brand link
    # from any -es.html page silently dropped the reader back into English. `lang_other`
    # already tells us which language THIS page is (its own alt-language toggle: a page
    # whose alt is "ES" is itself English, a page whose alt is "EN" is itself Spanish --
    # same convention wiki_sidebar() already uses for its own lang param), so derive the
    # right filenames/labels from it instead of hardcoding the English ones.
    is_es = bool(lang_other and lang_other[0] == "EN")
    if is_es:
        links = [
            ("docs",     "index-es.html",    "Inicio"),
            ("tutorial", "tutorial-es.html", "Tutorial"),
            ("roadmap",  "roadmap-es.html",  "Hoja de ruta"),
        ]
    else:
        links = [
            ("index",    "index.html",    "Home"),
            ("tutorial", "tutorial.html", "Tutorial"),
            ("roadmap",  "roadmap.html",  "Roadmap"),
        ]
    items = ""
    for key, href, label in links:
        cls = ' class="active"' if key == current else ""
        items += f'<a href="{href}"{cls}>{label}</a>\n'
    lang_html = ''
    if lang_other:
        alt_label, alt_href = lang_other
        cur_label = "ES" if alt_label == "EN" else "EN"
        lang_html = f'<div class="nav-lang"><span>{cur_label}</span><a href="{alt_href}">{alt_label}</a></div>'
    # Page icons per category
    page_icons = {
        "index.html": "zap", "index-es.html": "book", "tutorial.html": "terminal",
        "tutorial-es.html": "terminal", "roadmap.html": "layers",
        "architecture.html": "cpu", "cve-chains.html": "shield",
        "cve-results.html": "check", "cve-results-es.html": "check",
        "firmware.html": "package", "kernel-exploits.html": "lock",
        "finetune.html": "cpu", "mcp-tools.html": "server",
        "web-ui.html": "layers",
        "getting-started.html": "terminal", "reference.html": "layers",
        "deployment.html": "server", "contributing.html": "check",
        "troubleshooting.html": "shield", "changelog.html": "book",
        "getting-started-es.html": "terminal", "reference-es.html": "layers",
        "deployment-es.html": "server", "contributing-es.html": "check",
        "troubleshooting-es.html": "shield", "changelog-es.html": "book",
        "architecture-es.html": "cpu", "cve-chains-es.html": "shield",
        "firmware-es.html": "package", "kernel-exploits-es.html": "lock",
        "finetune-es.html": "cpu", "mcp-tools-es.html": "server",
        "web-ui-es.html": "layers", "roadmap-es.html": "layers",
        "security.html": "lock", "security-es.html": "lock",
        "faq.html": "check", "faq-es.html": "check",
    }
    # Page descriptions
    page_desc = {
        "index.html": "Overview, install, quick start",
        "index-es.html": "Inicio, instalación, motor CVE",
        "tutorial.html": "Step-by-step guide: CVE to exploit",
        "tutorial-es.html": "Guía paso a paso: CVE al exploit",
        "roadmap.html": "v0.2–v0.5 planned features",
        "architecture.html": "Components, oracles, MCP, workflows",
        "cve-chains.html": "Multi-CVE chaining, exploit chains",
        "cve-results.html": "Every CVE attempted, verified and not, with real reasons",
        "cve-results-es.html": "Todos los CVEs intentados, verificados y no, con motivos reales",
        "firmware.html": "IoT firmware extraction & analysis",
        "kernel-exploits.html": "Kernel LPE, ret2usr, SMEP bypass",
        "finetune.html": "LoRA fine-tuning on security data",
        "mcp-tools.html": "Claude Desktop / VS Code MCP tools",
        "web-ui.html": "Exploit Dev + Binary Lab, live log streaming",
        "getting-started.html": "Requirements, install, first CVE run",
        "reference.html": "All BINORACLE_* environment variables",
        "deployment.html": "CI, GitHub Pages deploy, running locally",
        "contributing.html": "Repo structure, dev setup, tests",
        "troubleshooting.html": "FAQ from real issues found in this repo",
        "changelog.html": "Recent engine changes, by date",
        "getting-started-es.html": "Requisitos, instalación, primer CVE",
        "reference-es.html": "Todas las variables de entorno BINORACLE_*",
        "deployment-es.html": "CI, despliegue de GitHub Pages, ejecución local",
        "contributing-es.html": "Estructura del repo, configuración dev, tests",
        "troubleshooting-es.html": "FAQ con problemas reales de este repo",
        "changelog-es.html": "Cambios recientes del motor, por fecha",
        "architecture-es.html": "Componentes, oráculos, MCP, workflows",
        "cve-chains-es.html": "Encadenado de varios CVEs, cadenas de exploit",
        "firmware-es.html": "Extracción y análisis de firmware IoT",
        "kernel-exploits-es.html": "LPE de kernel, ret2usr, bypass de SMEP",
        "finetune-es.html": "Fine-tuning LoRA con datos de seguridad",
        "mcp-tools-es.html": "Herramientas MCP para Claude Desktop / VS Code",
        "web-ui-es.html": "Exploit Dev + Laboratorio de binarios, logs en vivo",
        "roadmap-es.html": "Funcionalidades planeadas v0.2-v0.5",
        "security.html": "Lab isolation, verified vs. not confirmed, data & CVE intel sources",
        "security-es.html": "Aislamiento de labs, verificado vs. no confirmado, datos y fuentes CVE",
        "faq.html": "Paid APIs, Docker, legal scope, platforms, MCP",
        "faq-es.html": "APIs de pago, Docker, alcance legal, plataformas, MCP",
    }
    search_items_js = ""
    for title, href, keywords in SEARCH_INDEX:
        kw_js = ", ".join(f'"{k}"' for k in keywords)
        icon = page_icons.get(href, "book")
        desc = page_desc.get(href, "")
        search_items_js += f'  {{title:"{title}",href:"{href}",kw:[{kw_js}],icon:"{icon}",desc:"{desc}"}},\n'
    s_ico_svg = ico('search','').replace('width="20" height="20"','width="15" height="15"')
    _nav_lbl = "Navegación" if is_es else "Navigation"
    _theme_lbl = "Cambiar a tema claro/oscuro" if is_es else "Toggle light/dark theme"
    return f"""
<nav class="nav">
  <button class="nav-toggle-btn nav-toggle-left" type="button"
          onclick="document.getElementById('doc-sidebar').classList.toggle('collapsed')"
          aria-label="Toggle navigation" title="{_nav_lbl}">{ico('panel-left')}</button>
  <a class="nav-brand" href="{"index-es.html" if is_es else "index.html"}">
    <img src="assets/logo.svg" alt="bin0racle logo">
    <span>bin0racle</span>
  </a>
  <div class="nav-links">
    {items}
  </div>
  <div class="nav-right">
    <div class="nav-search-wrap" id="nav-search-wrap">
      <span class="s-ico">{s_ico_svg}</span>
      <input type="search" id="nav-search-input" placeholder="Search docs..." autocomplete="off" aria-label="Search docs" spellcheck="false">
      <span class="s-kbd"><kbd>⌘</kbd><kbd>K</kbd></span>
      <div id="search-results"></div>
    </div>
    {lang_html}
    <button class="nav-toggle-btn nav-theme-toggle" type="button"
            onclick="window.__toggleTheme && window.__toggleTheme()"
            aria-label="{_theme_lbl}" title="{_theme_lbl}">
      <span class="theme-ico theme-ico-sun">{ico('sun')}</span>
      <span class="theme-ico theme-ico-moon">{ico('moon')}</span>
    </button>
    <a class="nav-gh" href="https://github.com/beafn28/binoracle" target="_blank" rel="noopener">
      {ico('github')} <span>GitHub</span>
    </a>
  </div>
</nav>
<script>
(function(){{
var ICONS={{}};
{chr(10).join(f"ICONS['{k}']='{v.replace(chr(39), chr(92)+chr(39))}'" for k,v in {
    'zap': ico('zap','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'book': ico('book','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'terminal': ico('terminal','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'layers': ico('layers','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'cpu': ico('cpu','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'shield': ico('shield','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'package': ico('package','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'lock': ico('lock','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'server': ico('server','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
    'check': ico('check','sr-icon').replace('width="20" height="20"','width="16" height="16"'),
}.items())}
var idx=[
{search_items_js}];
var inp=document.getElementById('nav-search-input');
var box=document.getElementById('search-results');
var cur=-1;
if(!inp)return;
function esc(s){{return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;')}}
function hi(text,q){{
  if(!q)return esc(text);
  var i=text.toLowerCase().indexOf(q.toLowerCase());
  if(i<0)return esc(text);
  return esc(text.slice(0,i))+'<mark>'+esc(text.slice(i,i+q.length))+'</mark>'+esc(text.slice(i+q.length));
}}
function render(hits,q){{
  if(!hits.length){{
    box.innerHTML='<div class="sr-empty">No results for <strong>'+esc(q)+'</strong></div>';
    box.classList.add('open');cur=-1;return;
  }}
  var html='<div class="sr-header">Pages: '+hits.length+' found</div>';
  hits.forEach(function(e,i){{
    var icon=ICONS[e.icon]||ICONS['book'];
    html+='<a class="sr-item" href="'+e.href+'" data-idx="'+i+'">'
      +'<span class="sr-icon">'+icon+'</span>'
      +'<span style="flex:1;min-width:0"><div class="sr-title">'+hi(e.title,q)+'</div>'
      +(e.desc?'<div class="sr-tags">'+esc(e.desc)+'</div>':'')
      +'</span>'
      +'<span class="sr-enter">↩</span>'
      +'</a>';
  }});
  html+='<div class="sr-footer">'
    +'<span><kbd>↑</kbd><kbd>↓</kbd> navegar</span>'
    +'<span><kbd>↩</kbd> abrir</span>'
    +'<span><kbd>Esc</kbd> cerrar</span>'
    +'</div>';
  box.innerHTML=html;
  box.classList.add('open');
  cur=-1;
}}
function setActive(n){{
  var items=box.querySelectorAll('.sr-item');
  if(!items.length)return;
  if(cur>=0&&cur<items.length)items[cur].classList.remove('active');
  cur=(n+items.length)%items.length;
  items[cur].classList.add('active');
  items[cur].scrollIntoView({{block:'nearest'}});
}}
inp.addEventListener('input',function(){{
  var q=inp.value.trim().toLowerCase();
  if(!q){{box.innerHTML='';box.classList.remove('open');cur=-1;return;}}
  var hits=idx.filter(function(e){{
    return e.title.toLowerCase().includes(q)||e.kw.some(function(k){{return k.includes(q);}});
  }});
  render(hits,q);
}});
inp.addEventListener('focus',function(){{
  if(!inp.value.trim()&&!box.classList.contains('open')){{
    render(idx,'');
  }}
}});
inp.addEventListener('keydown',function(e){{
  if(!box.classList.contains('open'))return;
  if(e.key==='ArrowDown'){{e.preventDefault();setActive(cur+1);}}
  else if(e.key==='ArrowUp'){{e.preventDefault();setActive(cur-1);}}
  else if(e.key==='Enter'){{
    var items=box.querySelectorAll('.sr-item');
    if(cur>=0&&cur<items.length){{e.preventDefault();location.href=items[cur].href;}}
  }}
  else if(e.key==='Escape'){{box.classList.remove('open');inp.blur();cur=-1;}}
}});
document.addEventListener('keydown',function(e){{
  if((e.metaKey||e.ctrlKey)&&e.key==='k'){{e.preventDefault();inp.focus();inp.select();}}
}});
document.addEventListener('click',function(e){{
  if(!document.getElementById('nav-search-wrap').contains(e.target)){{
    box.classList.remove('open');cur=-1;
  }}
}});
}})();
</script>"""

def footer(is_es=False):
    # Same bug as nav()'s brand/Home/Tutorial/Roadmap links used to have: this used to
    # be a plain hardcoded EN footer with no language param at all, so every -es.html
    # page's footer sent "Home"/"Roadmap" readers to the English pages too.
    home_href, home_label = ("index-es.html", "Inicio") if is_es else ("index.html", "Home")
    roadmap_href, roadmap_label = ("roadmap-es.html", "Hoja de ruta") if is_es else ("roadmap.html", "Roadmap")
    return f"""
<footer>
  <div class="footer">
    <div class="footer-left">
      <span>MIT &copy; 2026 Beatriz Fresno Naumova</span>
      <span class="footer-version" title="{'Versión del paquete, leída de pyproject.toml' if is_es else 'Package version, read from pyproject.toml'}">v{VERSION}</span>
    </div>
    <div class="footer-links">
      <a href="{home_href}">{home_label}</a>
      <a href="{roadmap_href}">{roadmap_label}</a>
      <a href="https://github.com/beafn28/binoracle/issues" target="_blank" rel="noopener">Issues</a>
      <a href="https://github.com/beafn28/binoracle" target="_blank" rel="noopener">GitHub</a>
    </div>
  </div>
</footer>"""

def shell(title, current, body, lang_other=None):
    # A page's own language is the inverse of its lang_other toggle: a page offering
    # an "ES" alt is itself English, a page offering an "EN" alt is itself Spanish --
    # same convention nav()/wiki_sidebar() use. Previously this wasn't checked at all:
    # <html lang="en"> was hardcoded on every page, including the Spanish ones.
    is_es = bool(lang_other and lang_other[0] == "EN")
    # Inject breadcrumbs right inside the page's own <main class="doc-content">,
    # just above its <h1> -- derived from wiki_sidebar()'s own category data
    # (NAV_GROUPS) rather than hand-written per page, so it can't drift from
    # the real sidebar grouping.
    crumbs = breadcrumbs(current, "es" if is_es else "en")
    if crumbs:
        body = re.sub(r'(<main class="doc-content"[^>]*>)', lambda m: m.group(1) + crumbs, body, count=1)
    return f"""<!DOCTYPE html>
<html lang="{'es' if is_es else 'en'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{THEME_SCRIPT}
<title>{title}</title>
<meta name="description" content="bin0racle: autonomous CVE exploit research and binary reverse engineering, fully local.">
<style>{CSS}</style>
</head>
<body>
{nav(current, lang_other)}
{body}
{footer(is_es)}
</body>
</html>"""

# ---------------------------------------------------------------------------
# Sidebar categories: the single source of truth for both wiki_sidebar()'s
# grouped nav links and breadcrumbs() (so breadcrumbs can never drift out of
# sync with the real sidebar grouping -- they're built from this, not
# hand-written per page).
# ---------------------------------------------------------------------------
NAV_GROUPS = {
    "en": [
        ("Start here", [
            ("index",          "index.html",          "Home"),
            ("getting-started","getting-started.html","Getting Started"),
            ("tutorial",       "tutorial.html",       "Tutorial"),
        ]),
        ("Reference", [
            ("architecture",   "architecture.html",   "Architecture"),
            ("reference",      "reference.html",      "Reference"),
            ("security",       "security.html",       "Security Model"),
            ("deployment",     "deployment.html",     "Deployment"),
            ("contributing",   "contributing.html",   "Contributing"),
        ]),
        ("Deep dives", [
            ("cve-chains",     "cve-chains.html",     "CVE Chains"),
            ("cve-results",    "cve-results.html",    "CVE Results"),
            ("firmware",       "firmware.html",       "Firmware"),
            ("kernel-exploits","kernel-exploits.html","Kernel Exploits"),
            ("finetune",       "finetune.html",       "Fine-tuning"),
            ("mcp-tools",      "mcp-tools.html",      "MCP Tools"),
            ("web-ui",         "web-ui.html",         "Web UI"),
        ]),
        ("Project", [
            ("roadmap",        "roadmap.html",        "Roadmap"),
            ("faq",            "faq.html",            "FAQ"),
            ("troubleshooting","troubleshooting.html","Troubleshooting"),
            ("changelog",      "changelog.html",      "Changelog"),
        ]),
    ],
    "es": [
        ("Empieza aquí", [
            ("docs",             "index-es.html",             "Inicio"),
            ("getting-started",  "getting-started-es.html",   "Primeros pasos"),
            ("tutorial",         "tutorial-es.html",          "Tutorial"),
        ]),
        ("Referencia", [
            ("architecture",     "architecture-es.html",      "Arquitectura"),
            ("reference",        "reference-es.html",         "Referencia"),
            ("security",         "security-es.html",          "Modelo de seguridad"),
            ("deployment",       "deployment-es.html",        "Despliegue"),
            ("contributing",     "contributing-es.html",      "Contribuir"),
        ]),
        ("Profundización", [
            ("cve-chains",       "cve-chains-es.html",        "Cadenas de CVEs"),
            ("cve-results",      "cve-results-es.html",       "Resultados de CVEs"),
            ("firmware",         "firmware-es.html",          "Firmware"),
            ("kernel-exploits",  "kernel-exploits-es.html",   "Exploits de kernel"),
            ("finetune",         "finetune-es.html",          "Fine-tuning"),
            ("mcp-tools",        "mcp-tools-es.html",         "Herramientas MCP"),
            ("web-ui",           "web-ui-es.html",            "Interfaz web"),
        ]),
        ("Proyecto", [
            ("roadmap",          "roadmap-es.html",           "Hoja de ruta"),
            ("faq",              "faq-es.html",               "Preguntas frecuentes"),
            ("troubleshooting",  "troubleshooting-es.html",   "Solución de problemas"),
            ("changelog",        "changelog-es.html",         "Changelog"),
        ]),
    ],
}

def breadcrumbs(current, lang="en"):
    """Build 'Home / Category / Page' breadcrumb markup for one page.

    Pulled straight from NAV_GROUPS -- the exact same category data
    wiki_sidebar() groups its links under -- so a page's breadcrumb trail
    can't say something the sidebar doesn't already say. The category
    (e.g. "Deep dives"/"Profundización") has no page of its own in this
    wiki, so it renders as plain text, not a dead link; Home and the
    current page follow the usual breadcrumb convention (Home links out,
    the current page is plain text since it's already where you are).
    """
    is_es = lang != "en"
    home_href, home_label = ("index-es.html", "Inicio") if is_es else ("index.html", "Home")
    home_key = "docs" if is_es else "index"
    if current == home_key:
        return ""  # the home page itself has no path above it
    group_label, page_label = None, None
    for g_label, items in NAV_GROUPS["es" if is_es else "en"]:
        for key, _href, label in items:
            if key == current:
                group_label, page_label = g_label, label
                break
        if group_label:
            break
    if not page_label:
        return ""  # unknown `current` key -- fail quiet, no broken crumb trail
    return (
        '<nav class="breadcrumbs" aria-label="Breadcrumb">'
        f'<a href="{home_href}">{home_label}</a>'
        '<span class="crumb-sep">/</span>'
        f'<span class="crumb-group">{group_label}</span>'
        '<span class="crumb-sep">/</span>'
        f'<span class="crumb-current" aria-current="page">{page_label}</span>'
        '</nav>\n  '
    )

# ---------------------------------------------------------------------------
# Wiki sidebar: shared across all documentation pages
# ---------------------------------------------------------------------------
def wiki_sidebar(current, lang="en"):
    section_map = {
        "index": [
            ("#overview",         "Overview"),
            ("#quick-start",      "Quick Start"),
            ("#two-pipelines",    "Two Pipelines"),
            ("#cve-engine",       "CVE Engine"),
            ("#cve-how",          "↳ How it works"),
            ("#cve-vuln-classes", "↳ Vuln classes"),
            ("#cve-commands",     "↳ Commands"),
            ("#benchmark",        "↳ Benchmark"),
            ("#binary-re",        "Binary RE Engine"),
            ("#re-analysis",      "↳ Analysis types"),
            ("#re-exploitation",  "↳ Exploitation"),
            ("#re-formats",       "↳ Formats"),
            ("#re-commands",      "↳ Commands"),
            ("#reports",          "Reports"),
            ("#mcp-server",       "MCP Integration"),
            ("#cli-reference",    "CLI Reference"),
            ("#installation",     "Installation"),
            ("#configuration",    "Configuration"),
            ("#architecture",     "Architecture"),
            ("#corpus",           "Practice Corpus"),
            ("#roadmap",          "Roadmap"),
        ],
        "docs": [
            ("#descripcion",    "Descripción"),
            ("#instalacion",    "Instalación"),
            ("#dos-motores",    "Dos motores"),
            ("#motor-cve",      "Motor CVE"),
            ("#motor-como",         "↳ Cómo funciona"),
            ("#motor-vuln-clases",  "↳ Clases de vuln"),
            ("#motor-comandos",     "↳ Comandos"),
            ("#benchmark",          "↳ Benchmark"),
            ("#motor-re-binario","Motor RE Binario"),
            ("#motor-re-analisis",     "↳ Tipos de análisis"),
            ("#motor-re-explotacion",  "↳ Explotación"),
            ("#motor-re-formatos",     "↳ Formatos"),
            ("#motor-re-comandos",     "↳ Comandos"),
            ("#informes",       "Informes"),
            ("#integracion-mcp","Integración MCP"),
            ("#referencia-comandos","Referencia CLI"),
            ("#instalacion-paquete","Instalación"),
            ("#configuracion",  "Configuración"),
            ("#arquitectura",   "Arquitectura"),
            ("#corpus",         "Corpus"),
            ("#hoja-ruta",      "Hoja de ruta"),
        ],
        "tutorial": (
            [
                ("#overview",  "Overview"),
                ("#install",   "Installation"),
                ("#configure", "Configuration"),
                ("#cve",       "CVE Engine"),
                ("#binary",    "Binary RE"),
                ("#mcp",       "MCP Server"),
                ("#reports",   "Reports"),
                ("#corpus",    "Practice Corpus"),
            ] if lang == "en" else [
                ("#descripcion",  "Descripción"),
                ("#instalacion",  "Instalación"),
                ("#configuracion","Configuración"),
                ("#motor-cve",    "Motor CVE"),
                ("#binario",      "Motor RE Binario"),
                ("#mcp",          "Servidor MCP"),
                ("#informes",     "Informes"),
                ("#corpus",       "Corpus de práctica"),
            ]
        ),
        "roadmap": (
            [
                ("#v02",          "v0.2"),
                ("#v03",          "v0.3"),
                ("#v04",          "v0.4"),
                ("#v05",          "v0.5"),
                ("#cve-engine-status","CVE verification engine"),
                ("#cross-cutting","Cross-cutting quality"),
                ("#out-of-scope", "Out of scope"),
            ] if lang == "en" else [
                ("#v02",          "v0.2"),
                ("#v03",          "v0.3"),
                ("#v04",          "v0.4"),
                ("#v05",          "v0.5"),
                ("#cve-engine-status","Motor de verificación CVE"),
                ("#cross-cutting","Calidad transversal"),
                ("#out-of-scope", "Fuera de alcance"),
            ]
        ),
        "architecture": (
            [
                ("#overview",     "Overview"),
                ("#components",   "Components"),
                ("#diagram",      "Architecture Diagram"),
                ("#data-flow",    "Data Flow"),
                ("#cli-layer",    "CLI Layer"),
                ("#agent-layer",  "Agent Layer"),
                ("#llm-escalation", "Model Escalation (Stage 5b)"),
                ("#oracle-layer", "Oracle Layer"),
                ("#web-verify",   "Generic Web Vulnerability Verification"),
                ("#dsl-sqli",     "↳ CMS Query-DSL-Aware SQLi"),
                ("#rag-layer",    "Knowledge Base (RAG)"),
                ("#report-layer", "Report Layer"),
                ("#store",        "Session Store"),
                ("#mcp-layer",    "MCP Server"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#components",   "Componentes"),
                ("#diagram",      "Diagrama de arquitectura"),
                ("#data-flow",    "Flujo de datos"),
                ("#cli-layer",    "Capa CLI"),
                ("#agent-layer",  "Capa de agente"),
                ("#llm-escalation", "Escalada de modelo (Stage 5b)"),
                ("#oracle-layer", "Capa de oráculos"),
                ("#web-verify",   "Verificación Genérica de Vulnerabilidades Web"),
                ("#dsl-sqli",     "↳ SQLi consciente del DSL de consulta de CMS"),
                ("#rag-layer",    "Base de conocimiento (RAG)"),
                ("#report-layer", "Capa de informes"),
                ("#store",        "Almacén de sesión"),
                ("#mcp-layer",    "Servidor MCP"),
            ]
        ),
        "getting-started": (
            [
                ("#overview",      "Overview"),
                ("#requirements",  "Requirements"),
                ("#install",       "Install"),
                ("#verify-setup",  "Verify the setup"),
                ("#first-run",     "Your first investigation"),
                ("#next-steps",    "Next steps"),
            ] if lang == "en" else [
                ("#overview",      "Visión general"),
                ("#requirements",  "Requisitos"),
                ("#install",       "Instalación"),
                ("#verify-setup",  "Verifica la instalación"),
                ("#first-run",     "Tu primera investigación"),
                ("#next-steps",    "Siguientes pasos"),
            ]
        ),
        "reference": (
            [
                ("#overview",       "Overview"),
                ("#llm-backend",    "LLM Backend"),
                ("#docker-lab",     "Docker / Lab"),
                ("#augmented",      "Augmented Reversing"),
                ("#budgets",        "Budgets &amp; Limits"),
                ("#rag",            "RAG"),
                ("#reporting",      "Reporting &amp; Submission"),
                ("#misc",           "Misc / System"),
            ] if lang == "en" else [
                ("#overview",       "Visión general"),
                ("#llm-backend",    "Backend LLM"),
                ("#docker-lab",     "Docker / Laboratorio"),
                ("#augmented",      "Reversing Aumentado"),
                ("#budgets",        "Presupuestos y límites"),
                ("#rag",            "RAG"),
                ("#reporting",      "Informes y envío"),
                ("#misc",           "Misc / Sistema"),
            ]
        ),
        "deployment": (
            [
                ("#overview",  "Overview"),
                ("#local",     "Running Locally"),
                ("#ci",        "Continuous Integration"),
                ("#pages",     "GitHub Pages Deploy"),
            ] if lang == "en" else [
                ("#overview",  "Visión general"),
                ("#local",     "Ejecución local"),
                ("#ci",        "Integración continua"),
                ("#pages",     "Despliegue de GitHub Pages"),
            ]
        ),
        "contributing": (
            [
                ("#overview",    "Overview"),
                ("#structure",   "Repository Structure"),
                ("#setup",       "Dev Setup"),
                ("#tests",       "Running Tests"),
                ("#conventions", "Conventions"),
            ] if lang == "en" else [
                ("#overview",    "Visión general"),
                ("#structure",   "Estructura del repositorio"),
                ("#setup",       "Configuración de desarrollo"),
                ("#tests",       "Ejecutar los Tests"),
                ("#conventions", "Convenciones"),
            ]
        ),
        "troubleshooting": (
            [
                ("#overview", "Overview"),
                ("#engine",   "Engine / Verification"),
                ("#reports",  "Reports &amp; Screenshots"),
                ("#docker",   "Docker"),
            ] if lang == "en" else [
                ("#overview", "Visión general"),
                ("#engine",   "Motor / Verificación"),
                ("#reports",  "Informes y capturas"),
                ("#docker",   "Docker"),
            ]
        ),
        "changelog": [
            ("#overview", "Overview" if lang == "en" else "Visión general"),
        ],
        "cve-chains": (
            [
                ("#overview",     "Overview"),
                ("#what-is",      "What are CVE chains"),
                ("#pipeline",     "Chain Pipeline"),
                ("#diagram",      "Chain Flow Diagram"),
                ("#command",      "Command Reference"),
                ("#examples",     "Examples"),
                ("#output",       "Output Format"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#what-is",      "Qué son las cadenas de CVEs"),
                ("#pipeline",     "Pipeline de la Cadena"),
                ("#diagram",      "Diagrama de flujo"),
                ("#command",      "Referencia de comandos"),
                ("#examples",     "Ejemplos"),
                ("#output",       "Formato de salida"),
            ]
        ),
        "cve-results": (
            [
                ("#overview",     "Overview"),
                ("#by-class",     "By Vulnerability Class"),
                ("#full-table",   "Full CVE List"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#by-class",     "Por clase de vulnerabilidad"),
                ("#full-table",   "Listado completo de CVEs"),
            ]
        ),
        "firmware": (
            [
                ("#overview",     "Overview"),
                ("#layers",       "Firmware Layers"),
                ("#extraction",   "Extraction"),
                ("#analysis",     "Binary Analysis"),
                ("#mitigations",  "Mitigations"),
                ("#use-cases",    "Use Cases"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#layers",       "Capas del firmware"),
                ("#extraction",   "Extracción"),
                ("#analysis",     "Análisis de binarios"),
                ("#mitigations",  "Mitigaciones"),
                ("#use-cases",    "Casos de uso"),
            ]
        ),
        "kernel-exploits": (
            [
                ("#overview",     "Overview"),
                ("#techniques",   "Primitive Catalogue"),
                ("#command",      "Command Reference"),
                ("#examples",     "Examples"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#techniques",   "Catálogo de primitivas"),
                ("#command",      "Referencia de comandos"),
                ("#examples",     "Ejemplos"),
            ]
        ),
        "finetune": (
            [
                ("#overview",     "Overview"),
                ("#architecture", "LoRA Architecture"),
                ("#dataset",      "Dataset Generation"),
                ("#command",      "finetune Command"),
                ("#jsonl",        "JSONL Format"),
                ("#workflow",     "Full Workflow"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#architecture", "Arquitectura LoRA"),
                ("#dataset",      "Generación del dataset"),
                ("#command",      "Comando finetune"),
                ("#jsonl",        "Formato JSONL"),
                ("#workflow",     "Flujo completo"),
            ]
        ),
        "mcp-tools": (
            [
                ("#overview",     "Overview"),
                ("#setup",        "Setup"),
                ("#tools-list",   "Tools Reference"),
                ("#scan-internals","↳ How scan works"),
                ("#claude-desktop","Claude Desktop"),
                ("#vscode",       "VS Code"),
                ("#examples",     "Examples"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#setup",        "Configuración"),
                ("#tools-list",   "Referencia de herramientas"),
                ("#scan-internals","↳ Cómo funciona scan"),
                ("#claude-desktop","Claude Desktop"),
                ("#vscode",       "VS Code"),
                ("#examples",     "Ejemplos"),
            ]
        ),
        "web-ui": (
            [
                ("#overview",     "Overview"),
                ("#start",        "Starting the UI"),
                ("#exploit-dev",  "Exploit Dev"),
                ("#binary-lab",   "Binary Lab"),
                ("#all-tools",    "Tabs Reference"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#start",        "Arrancar la Interfaz"),
                ("#exploit-dev",  "Exploit Dev"),
                ("#binary-lab",   "Laboratorio de binarios"),
                ("#all-tools",    "Referencia de pestañas"),
            ]
        ),
        "security": (
            [
                ("#overview",           "Overview"),
                ("#isolation",          "Lab Isolation"),
                ("#no-false-positives", "No False Positives"),
                ("#data-local",         "Data &amp; Local-First"),
                ("#cve-intel",          "Public CVE Intel"),
                ("#authorized-use",    "Authorized Use Only"),
            ] if lang == "en" else [
                ("#overview",           "Visión general"),
                ("#isolation",          "Aislamiento de laboratorios"),
                ("#no-false-positives", "Sin Falsos Positivos"),
                ("#data-local",         "Datos y local por defecto"),
                ("#cve-intel",          "Inteligencia CVE pública"),
                ("#authorized-use",    "Solo uso autorizado"),
            ]
        ),
        "faq": (
            [
                ("#overview",     "Overview"),
                ("#cost",         "Cost &amp; backend"),
                ("#docker-faq",   "Docker"),
                ("#legal-faq",    "Legal &amp; scope"),
                ("#platform-faq", "Platform &amp; integration"),
            ] if lang == "en" else [
                ("#overview",     "Visión general"),
                ("#cost",         "Coste y backend"),
                ("#docker-faq",   "Docker"),
                ("#legal-faq",    "Legal y alcance"),
                ("#platform-faq", "Plataforma e integración"),
            ]
        ),
    }

    sections = section_map.get(current, [])
    def _toc_link(h, l):
        if l.startswith("↳ "):
            return f'<a href="{h}" class="toc-sub">{l[2:]}</a>\n'
        return f'<a href="{h}">{l}</a>\n'
    toc_html = "".join(_toc_link(h, l) for h, l in sections)

    lang_toggle = ""

    if lang == "en":
        sec_lbl, nav_lbl, lnk_lbl = "On this page", "Navigation", "Links"
    else:
        sec_lbl, nav_lbl, lnk_lbl = "En esta página", "Navegación", "Enlaces"

    # Grouped so the sidebar reads as sections, not one long flat list: each
    # group gets its own small heading under "Navigation". NAV_GROUPS (module
    # level, shared with breadcrumbs()) is the single source of truth for
    # this grouping.
    nav_groups = NAV_GROUPS["en" if lang == "en" else "es"]

    nav_html = ""
    for group_label, items in nav_groups:
        nav_html += f'<p class="sidebar-group">{group_label}</p>\n'
        for key, href, label in items:
            cls = ' class="active"' if key == current else ""
            nav_html += f'<a href="{href}"{cls}>{label}</a>\n'

    # Two separate <aside> siblings, not one stacked column: the site-wide navigation
    # stays on the left, and this page's own header TOC moves to its own column on the
    # right (CSS `order` on .doc-layout's flex children puts it there regardless of HTML
    # source order, so every page-building function that embeds {wiki_sidebar(...)} right
    # before <main> keeps working unchanged -- both asides just travel together as one
    # string from this single call site).
    nav_aside = (
        f'<aside class="doc-sidebar" id="doc-sidebar">\n'
        f'{lang_toggle}'
        f'<div class="doc-sidebar-header">'
        f'<p class="sidebar-section">{nav_lbl}</p>'
        f'</div>\n'
        f'<div class="doc-sidebar-links">'
        f'{nav_html}'
        f'<hr class="sidebar-sep">\n'
        f'<p class="sidebar-section">{lnk_lbl}</p>\n'
        f'<a href="https://github.com/beafn28/binoracle" target="_blank" rel="noopener">GitHub ↗</a>\n'
        f'<a href="https://github.com/beafn28/binoracle/issues" target="_blank" rel="noopener">Issues ↗</a>\n'
        f'</div>'
        f'</aside>'
    )
    toc_aside = (
        f'<aside class="doc-toc" id="doc-toc">\n'
        f'<div class="doc-toc-header">'
        f'<p class="sidebar-section">{sec_lbl}</p>'
        f'</div>\n'
        f'<div class="doc-toc-links">{toc_html}</div>'
        f'</aside>'
    ) if toc_html else ""
    # The site-nav sidebar's show/hide control lives in the nav bar itself
    # (.nav-toggle-left in nav()) -- the page TOC has no collapse control.
    return nav_aside + toc_aside

# ---------------------------------------------------------------------------
# Landing page (English wiki home)
# ---------------------------------------------------------------------------
def index_page():
    # Read live from binoracle_batch_reports/*.json (same source _load_cve_results() the
    # CVE Results page uses) instead of a hardcoded number -- a hardcoded count is exactly
    # what went stale here before (ROADMAP.md's "52/79" fix, 2026-12-06): the moment the
    # corpus grows, a number typed into this page's prose silently stops being true.
    _cve_rows = _load_cve_results()
    _cve_total = len(_cve_rows)
    _cve_verified = sum(1 for r in _cve_rows if r["verified"])
    _cve_rate = round(100 * _cve_verified / _cve_total, 1) if _cve_total else 0.0
    _mcp_tool_count = _count_mcp_tools()
    vuln_rows = [
        ("SSTI", "Jinja2, Twig, Smarty", "yes"),
        ("SQLi (GET / POST / JSON / header)", "Python, Ruby, PHP, Java", "yes"),
        ("Path traversal / LFI", "Python, Ruby, Node, httpd", "yes"),
        ("RCE / command injection", "Python, Ruby, Node", "yes"),
        ("XSS (reflected / stored)", "Python, Node", "yes"),
        ("SSRF", "Python, Node", "yes"),
        ("XXE", "Java / Maven", "yes"),
        ("Deserialization", "Java, Ruby (Marshal)", "yes"),
        ("Auth bypass / IDOR", "Python, Ruby, Node", "yes"),
        ("File upload / webshell", "Python", "yes"),
        ("Open redirect", "Python, Ruby, Node", "yes"),
        ("CSRF", "Python, Ruby", "yes"),
        ("WordPress plugins (any public slug from wordpress.org)", "WP Docker", "yes"),
        ("Joomla extensions", "Joomla Docker", "yes"),
        ("Drupal modules", "Drupal Docker", "yes"),
        ("Apache httpd", "httpd Docker", "yes"),
        ("Spring / Struts / Log4j", "Maven", "yes"),
        ("PHP Composer packages", "PHP Docker", "yes"),
        ("npm / Node.js / Next.js / h3 / Nuxt", "Node Docker", "yes"),
        ("Ruby gems (Rails, Rack, Sinatra)", "Ruby Docker", "yes"),
        ("Ghost CMS", "Ghost Docker", "yes"),
        ("Directus (headless CMS)", "Directus Docker", "yes"),
        ("Strapi (headless CMS)", "Strapi Docker", "yes"),
    ]
    vuln_trs = "\n".join(
        f'<tr><td>{cls}</td><td><code>{eco}</code></td><td class="cmp-yes">{poc}</td></tr>'
        for cls, eco, poc in vuln_rows
    )

    exploit_rows = [
        ("Stack", "ret2win, ret2libc, ret2plt, ret2csu, SROP (x86-64/x86-32/aarch64), stack pivot, ROP chains"),
        ("Heap", "tcache dup, fastbin dup, UAF, double-free, House-of-Force/Spirit/Orange/Mind, large-bin attack, Botcake"),
        ("Format string", "%n arbitrary write, GOT overwrite, canary leak, PIE leak"),
        ("Low-level", "shellcode (NX off), bad-char scrubbing, IO_FILE exploit, DL-resolve, GOT hijack"),
        ("Canary bypass", "leak + reuse, fork brute-force"),
        ("PIE bypass", "partial overwrite, leak chain"),
    ]
    exploit_trs = "\n".join(
        f"<tr><td><strong>{fam}</strong></td><td>{tech}</td></tr>"
        for fam, tech in exploit_rows
    )

    format_rows = [
        ("ELF (x86-64 / x86 / ARM / MIPS / RISC-V)", "radare2, pyelftools, pwntools, angr, pwndbg"),
        ("PE / PE+ (Windows)", "pefile, LIEF, radare2"),
        ("Mach-O (macOS / iOS)", "LIEF, radare2"),
        ("APK / DEX (Android)", "apktool, jadx, androguard"),
        (".NET assemblies", "dnlib, ILSpy"),
        ("Go binaries", "go-dis, symbol recovery"),
        ("Rust binaries", "LIEF + symbol demangling"),
        ("WASM modules", "wabt, binaryen"),
        ("EVM bytecode", "pyevmasm"),
        ("SQLite databases", "sqlite3 schema + data dump"),
    ]
    format_trs = "\n".join(
        f"<tr><td>{fmt}</td><td>{be}</td></tr>"
        for fmt, be in format_rows
    )

    cmd_groups = [
        ("CVE investigation", [
            ("cve &lt;CVE&gt;", "Shortcut: full autonomous investigation with structured real-time logs"),
            ("investigate &lt;CVE&gt;", "Full autonomous pipeline for one CVE"),
            ("investigate-batch &lt;CVE...&gt;", "Parallel pipeline over several CVEs"),
            ("cve-chain &lt;CVE...&gt;", "Multi-CVE exploit chain (pivot analysis)"),
            ("cveplan &lt;CVE&gt;", "Exploitation schema from a CVE description, no lab run"),
        ]),
        ("Binary triage &amp; static inspection", [
            ("triage", "Mitigations, symbols, imports, sections (no model needed)"),
            ("identify", "Detect a file's format and route it to the right reader"),
            ("elf / pe / macho", "Format-specific static layout + mitigation candidates"),
            ("apk / dotnet / js / wasm", "Android / .NET / JS-Electron / WASM static inspection"),
            ("java / har / sqlite / evm", "JAR, HAR capture, SQLite DB, EVM bytecode inspection"),
            ("go / rust", "Build-info / heuristics for Go and Rust binaries"),
            ("secrets", "Scan any artifact for embedded IOCs/secrets"),
        ]),
        ("Exploit development", [
            ("autopwn / autopoc", "Try exploitation combinations / generate+verify ret2win in a sandbox"),
            ("rop / gadgets / arsenal", "ROP chain build, gadget search, best-gadget-per-register arsenal"),
            ("shellcode", "Generate shellcode (execve, cat) with pwntools"),
            ("heap", "Confirm heap corruption (double-free/overflow) by execution"),
            ("fmtstring", "Format-string leak/write helper"),
            ("cyclic / exploit-skeleton", "De Bruijn pattern/offset finder, pwntools skeleton generator"),
        ]),
        ("Dynamic analysis &amp; fuzzing", [
            ("dynamic", "Runtime analysis: adb/frida/live browser (authorized targets)"),
            ("fuzz / autofuzz", "Fuzzing harness generator / autonomous crash discovery"),
            ("verify", "Deterministic reachability proof with angr"),
        ]),
        ("Reverse-engineering assistance", [
            ("explain &lt;fn&gt;", "Explain a function, grounded in its disassembly"),
            ("ask / chat", "Grounded Q&amp;A or interactive REPL about a binary"),
            ("diff", "Patch-diff two binaries (n-day analysis)"),
            ("audit", "Let the local LLM autonomously audit and exploit the binary"),
        ]),
        ("Knowledge base (RAG)", [
            ("rag", "Show or toggle the RAG retrieval layers"),
            ("kb &lt;query&gt;", "Query the local exploitation knowledge base"),
            ("learn &lt;dir&gt;", "Index a folder of skills/docs into the knowledge base"),
        ]),
        ("Kernel &amp; firmware", [
            ("kernel-exploit [CVE]", "Exploit-skeleton generator for kernel primitives"),
            ("firmware &lt;image&gt;", "Extract and analyse a firmware image"),
        ]),
        ("Interfaces &amp; reports", [
            ("web", "Local web UI with live log streaming and PDF export"),
            ("mcp", "MCP server over stdio"),
            ("view &lt;binary&gt;", "Interactive HTML report, opened in the browser"),
            ("report &lt;binary&gt;", "Markdown report from a stored session"),
        ]),
    ]
    cmd_trs = "\n".join(
        f'<tr><td colspan="2" style="font-weight:600;padding-top:14px">{group}</td></tr>\n'
        + "\n".join(f"<tr><td><code>{cmd}</code></td><td>{desc}</td></tr>"
                     for cmd, desc in rows)
        for group, rows in cmd_groups
    )


    body = f"""
<div class="doc-layout">
  {wiki_sidebar("index", "en")}
  <main class="doc-content">

    <section class="hero">
      <span class="hero-eyebrow">Autonomous exploit research &middot; fully local</span>
      <h1 id="overview">bin0racle</h1>
    <p class="page-lead">Autonomous CVE exploit research and binary reverse engineering tool. All analysis runs locally. No data is sent to external services.</p>
      <div class="hero-actions">
        <a class="btn btn-primary" href="#quick-start">{ico('zap')} Quick Start</a>
        <a class="btn btn-ghost" href="https://github.com/beafn28/binoracle" target="_blank" rel="noopener">{ico('github')} View on GitHub</a>
      </div>
      <div class="doc-metrics">
        <div class="doc-metric"><div class="metric-value">20+</div><div class="metric-label">CVE classes</div></div>
        <div class="doc-metric"><div class="metric-value">50+</div><div class="metric-label">Exploit techniques</div></div>
        <div class="doc-metric"><div class="metric-value">10</div><div class="metric-label">Binary formats</div></div>
        <div class="doc-metric"><div class="metric-value">~100</div><div class="metric-label">MCP tools</div></div>
        <div class="doc-metric"><div class="metric-value">40+</div><div class="metric-label">Practice samples</div></div>
        <div class="doc-metric"><div class="metric-value">{_cve_rate}%</div><div class="metric-label">CVE verif. rate</div></div>
      </div>
    </section>

    <div class="doc-callout danger">
      <strong>Legal notice.</strong> bin0racle is a research and educational tool. All CVE labs run exclusively against Docker containers you provision locally on your own machine. Do not use this tool against systems you do not own or for which you lack explicit written authorization.
    </div>

    <h2 id="quick-start">Quick Start</h2>
    <p>Prerequisites: Python 3.10+, Docker 20.x+, Ollama 0.3+.</p>
    <pre><code># 1. Install binoracle (not yet on PyPI, install from source)
git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt

# 2. Install Ollama and pull the model (Linux / macOS)
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5-coder:7b

# 3. Configure the LLM backend
export BINORACLE_BACKEND=openai   # wire protocol name only -- points at Ollama below, not OpenAI's API
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b

# 4. Run the CVE engine on a real CVE
binoracle cve CVE-2025-27516

# 5. Analyse a binary
binoracle triage ./target_binary</code></pre>

    <div class="doc-callout tip">
      <strong>Persist configuration.</strong> Add the three <code>export</code> lines to <code>~/.bashrc</code> or <code>~/.zshrc</code> so they survive shell restarts.
    </div>

    <h2 id="two-pipelines">Two Pipelines</h2>
    <p>bin0racle exposes two independent analysis pipelines that can be used separately or combined.</p>
    <div class="doc-two-col">
      <div>
        <h4>CVE Pipeline</h4>
        <p>Takes a CVE identifier. Retrieves the NVD descriptor, passes it to a local LLM which generates exploit hypotheses autonomously. Provisions an ephemeral Docker Compose lab, executes the proof-of-concept, records Playwright screenshots at every verification step, and emits a self-contained HTML report to disk.</p>
        <p>No data is sent to external services. The LLM runs entirely on your machine via Ollama.</p>
        <pre><code>binoracle cve CVE-2025-27516
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334</code></pre>
      </div>
      <div>
        <h4>Binary RE Pipeline</h4>
        <p>Takes a binary file. Runs static analysis (symbols, imports, sections, mitigations), optionally dynamic tracing, feeds the decompiled output to the LLM which selects an exploit technique and generates a working pwntools script. Outputs a structured HTML report with the full reasoning chain.</p>
        <p>Supports ELF, PE, Mach-O, APK, WASM, Go, Rust, .NET, EVM, and SQLite formats.</p>
        <pre><code>binoracle triage  ./binary
binoracle autopwn ./binary</code></pre>
      </div>
    </div>

    <h2 id="cve-engine">CVE Engine: Autonomous Exploit Development</h2>
    <p>The CVE engine is a fully autonomous exploit-development pipeline. It receives a CVE identifier and, without any analyst-supplied hints, derives a working proof-of-concept, verifies it in an isolated Docker lab, and emits a self-contained HTML report with Playwright screenshots.</p>

    <pre class="doc-pipeline"> NVD / NIST          LLM local           Source code         Docker lab         Playwright          HTML report
 CVE descriptor  ──▶  Qwen 2.5 Coder  ──▶  static scanner  ──▶  ephemeral env  ──▶  screenshots    ──▶  disk only
                      zero hints           deterministic        Docker Compose      each step           HTML+CSS</pre>

    <h3 id="cve-how">How it works: 7 stages</h3>
    <table>
      <thead><tr><th>Stage</th><th>What happens</th><th>Component</th></tr></thead>
      <tbody>
        <tr>
          <td><strong>1 · NVD fetch</strong></td>
          <td>Retrieves the CVE record (CVSS score, affected version, plain-language description) from NIST/NVD plus any GitHub advisories or Exploit-DB entries found in the wild.</td>
          <td><code>cve_agent.py</code></td>
        </tr>
        <tr>
          <td><strong>2 · LLM hypothesis</strong></td>
          <td>The local LLM reads the raw description and proposes a structured exploit plan: vulnerability class (SSTI, SQLi, XSS, RCE…), affected endpoint or parameter, payload strategy, and which Docker scaffolder to provision. No human prompts guide this step.</td>
          <td><code>cve_agent.py</code></td>
        </tr>
        <tr>
          <td><strong>3 · Source-code download</strong></td>
          <td>The engine downloads the exact vulnerable version of the package (WordPress plugin, PyPI/npm/Composer/RubyGems package, or CMS) from its public registry and caches it locally.</td>
          <td><code>cve_agent.py</code></td>
        </tr>
        <tr>
          <td><strong>4 · Deterministic scanner</strong></td>
          <td>A static scanner reads the source code (no LLM at this step) and traces the injection path deterministically: it locates the REST/AJAX endpoint, the DB write, the render context (href, html, js_innerHTML, url, js_string), and derives the exact payload transform needed (e.g. base64-encode for WP REST API). This is the layer that catches render contexts the LLM might miss.</td>
          <td><code>websource.py</code></td>
        </tr>
        <tr>
          <td><strong>5 · Docker lab</strong></td>
          <td>Spins up an ephemeral Docker Compose environment scoped to the CVE: the right CMS version, the right DB, the right plugin or package. Dedicated scaffolders cover WordPress (100+ plugins), Ghost, Directus, and Strapi. For WordPress CVEs: wp-cli installation, plugin activation, subscriber/admin creation; when a plugin crashes the HTTP auth flow, a WP-CLI cookie fallback generates auth cookies directly; AJAX endpoints returning <code>0</code> trigger automatic nonce generation and retry. The lab is torn down automatically after the run.</td>
          <td><code>wpverify.py</code></td>
        </tr>
        <tr>
          <td><strong>6 · Headless browser verification</strong></td>
          <td>Playwright drives a real Chromium instance to execute the exploit: injects payloads via the REST/AJAX endpoint as a low-privilege user, then loads the admin view and checks whether the XSS fires (document.title marker), the SQLi leaks data, or the SSRF reaches the internal host. Captures a screenshot at every verification step.</td>
          <td><code>wpverify.py</code></td>
        </tr>
        <tr>
          <td><strong>7 · Report</strong></td>
          <td>Emits a self-contained HTML report to disk: executive summary, CVSS score, full LLM reasoning chain, winning payload, step-by-step Playwright screenshots, complete curl / Python PoC, and remediation guidance.</td>
          <td><code>report.py</code></td>
        </tr>
      </tbody>
    </table>

    <div class="doc-callout tip">
      <strong>Deterministic scanner vs. LLM.</strong> The two layers complement each other. The LLM identifies the vulnerability class and rough attack surface. The deterministic scanner reads the actual source code to find the exact endpoint, DB table, column name, payload transform, and render context, without hallucinating. Only the scanner output is used for the actual exploit attempt.
    </div>

    <h3 id="cve-vuln-classes">Supported vulnerability classes</h3>
    <table>
      <thead><tr><th>Class</th><th>Ecosystems</th><th>Auto PoC</th></tr></thead>
      <tbody>{vuln_trs}</tbody>
    </table>

    <h3 id="cve-commands">Commands</h3>
    <pre><code># Single CVE, default language (Spanish)
binoracle cve CVE-2025-27516

# Single CVE, English report
binoracle cve CVE-2025-27516 --lang en

# Single CVE, write HTML report to file
binoracle cve CVE-2025-27516 --html ./reports/CVE-2025-27516.html

# Batch run, parallelized (3 at a time, 500s budget per CVE)
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 CVE-2025-59681 --parallel 3 --budget 500 --chain

# Batch with HTML output directory
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 --html-dir ./reports/ --parallel 2</code></pre>

    <h2 id="benchmark">CVE Verification Rate</h2>
    <p>bin0racle has been run against a corpus of {_cve_total} CVEs spanning WordPress plugins, Python frameworks, Node.js / Ruby CMS, and generic Docker targets. Each CVE result requires a concrete artifact in an isolated Docker lab (extracted data for SQLi, executed code for RCE, a fired marker for XSS, a retrieved internal resource for SSRF) -- an HTTP status code or the LLM's own confidence statement is never accepted as proof. The full list, including every CVE that did <em>not</em> verify and why, is on the <a href="cve-results.html">CVE Results</a> page.</p>

    <div class="doc-metrics">
      <div class="doc-metric"><div class="metric-value">{_cve_total}</div><div class="metric-label">CVEs in corpus</div></div>
      <div class="doc-metric"><div class="metric-value">{_cve_verified}</div><div class="metric-label">Verified</div></div>
      <div class="doc-metric"><div class="metric-value">{_cve_rate}%</div><div class="metric-label">Verification rate</div></div>
      <div class="doc-metric"><div class="metric-value">$0</div><div class="metric-label">Cost per CVE</div></div>
    </div>

    <table>
      <thead><tr><th>Tool</th><th>CVE corpus</th><th>Verif. rate</th><th>Cost / CVE</th><th>Runs locally</th></tr></thead>
      <tbody>
        <tr>
          <td><strong>bin0racle</strong></td>
          <td>{_cve_total} (WP plugins, Django, Flask, Ghost, Directus, Strapi, Ruby, Rack…)</td>
          <td class="cmp-yes">{_cve_rate} %</td>
          <td class="cmp-yes">$0 (Qwen 2.5 Coder via Ollama)</td>
          <td class="cmp-yes">yes</td>
        </tr>
        <tr>
          <td>CVE-Genie</td>
          <td>100 (web apps)</td>
          <td>51 %</td>
          <td>$2.77 (GPT-4o)</td>
          <td class="cmp-no">no</td>
        </tr>
      </tbody>
    </table>

    <div class="doc-callout tip">
      <strong>Methodology and caveats.</strong> Every bin0racle result requires a concrete artifact, never an HTTP status code or error message alone. The CVE-Genie row is included for context, not as a head-to-head claim: the two corpora are different ({_cve_total} WordPress-heavy targets here vs. 100 general web apps there), the vulnerability-class mix differs, and "verified" may not be defined identically between the two projects -- treat the comparison as directional, not a controlled benchmark.
    </div>

    <h2 id="binary-re">Binary RE Engine: Reversing &amp; Exploitation</h2>
    <p>The binary RE engine takes a binary file and autonomously produces an exploit chain, decompiled output with LLM annotations, and a structured HTML report. It covers 50+ exploit techniques across all major binary formats. All analysis runs locally. The binary is never uploaded anywhere.</p>

    <pre class="doc-pipeline"> Binary input
     │
     ├── 1 · Static triage ── checksec, symbols, imports, section layout, entropy scan
     │
     ├── 2 · Multi-backend decompile ── Ghidra / radare2 / angr / pwndbg (auto-selected)
     │                                   + LLM annotation of decompiled pseudocode
     │
     ├── 3 · Vuln pattern detection ── taint analysis, dangerous sinks, format-string calls,
     │                                  integer overflows, UAF patterns, stack smashing hints
     │
     ├── 4 · Technique selection ── LLM picks the right primitive based on mitigations
     │                               (NX/PIE/RELRO/canary) and gadget availability
     │
     ├── 5 · Dynamic (optional) ── strace / ltrace / gdb automation, crash triage
     │
     └── 6 · Exploit generation ── pwntools script, gadget chains, shellcode (bad-char filtered)
                                    + self-contained HTML report</pre>

    <h3 id="re-analysis">Analysis types</h3>
    <table>
      <thead><tr><th>Type</th><th>Command</th><th>What it produces</th></tr></thead>
      <tbody>
        <tr><td><strong>Static triage</strong></td><td><code>binoracle triage</code></td><td>NX, PIE, RELRO, canary, Fortify, CFI status; symbol table; imported functions; section layout; entropy scan for packed/encrypted regions (no model needed)</td></tr>
        <tr><td><strong>Decompilation</strong></td><td><code>binoracle audit</code> / <code>view</code></td><td>Pseudo-C output from Ghidra, radare2, angr and/or pwndbg as part of the autonomous audit; LLM-annotated to highlight dangerous patterns (gets, strcpy, printf, malloc/free, memcpy with attacker-controlled size)</td></tr>
        <tr><td><strong>Vuln hunt</strong></td><td><code>binoracle hunt</code></td><td>Finds vulnerability hypotheses and verifies them against the oracle registry (grounding); flags reachable sinks, controlled buffer sizes, and format-string arguments</td></tr>
        <tr><td><strong>Dynamic trace</strong></td><td><code>binoracle hunt --dynamic</code></td><td>gdb (Linux) / lldb (macOS) crash triage with register dump and backtrace, used by the agent loop and autofuzz to confirm a crashing input; <code>binoracle dynamic</code> is a separate command for adb/Frida/live-browser observation, not local debugger tracing</td></tr>
        <tr><td><strong>Fuzzing</strong></td><td><code>binoracle fuzz</code></td><td>Template/harness generator by default; <code>--run</code> actually builds and drives afl-fuzz (coverage-guided) and feeds any crash back for confirmation</td></tr>
        <tr><td><strong>Hardening audit</strong></td><td><code>binoracle triage</code></td><td>The mitigation portion of triage's output: full NX/PIE/RELRO/canary/Fortify/CFI inventory (bypass technique selection is the LLM's job inside <code>autopwn</code>/<code>audit</code>, not a separate command)</td></tr>
        <tr><td><strong>Patch diff / N-day</strong></td><td><code>binoracle diff</code></td><td>Binary diff between two versions; highlights new/removed functions and changed basic blocks; isolates the patched vulnerability for N-day analysis</td></tr>
        <tr><td><strong>IOC scan</strong></td><td><code>binoracle secrets</code></td><td>Scans any artifact for embedded IOCs/secrets: URLs, credentials, keys, high-entropy tokens</td></tr>
        <tr><td><strong>Full audit</strong></td><td><code>binoracle audit</code></td><td>Lets the local LLM autonomously audit (and, where applicable, exploit) the binary, combining all static oracles in one pass + LLM synthesis report</td></tr>
      </tbody>
    </table>

    <h3 id="re-exploitation">Exploit chain generation</h3>
    <p>The engine selects an exploit primitive based on detected mitigations and available gadgets, then generates a complete pwntools script.</p>
    <table>
      <thead><tr><th>Family</th><th>Techniques</th></tr></thead>
      <tbody>{exploit_trs}</tbody>
    </table>

    <div class="doc-callout tip">
      <strong>Technique selection logic.</strong> The LLM reads the mitigation report and the decompiled output together. If NX is on it uses ROP; if PIE is on it adds a leak gadget first; if a canary is present it looks for a format-string leak or fork brute-force; if the heap allocator is ptmalloc it selects the right House-of-X variant based on libc version. The pwntools script is emitted with inline comments explaining every step.
    </div>

    <h3 id="re-formats">Supported formats</h3>
    <table>
      <thead><tr><th>Format</th><th>Analysis backends</th></tr></thead>
      <tbody>{format_trs}</tbody>
    </table>

    <h3 id="re-commands">Commands</h3>
    <pre><code>binoracle triage ./binary        # static triage: mitigations, symbols, imports, sections
binoracle audit ./binary         # decompile + all static oracles + LLM synthesis (and exploitation)
binoracle hunt ./binary          # find + verify vulnerability hypotheses against oracles
binoracle autopwn ./binary       # full exploit chain, technique auto-selected, verified by execution
binoracle rop ./binary           # ROP gadget search + chain synthesis
binoracle arsenal ./binary       # best ROP gadget per register, syscall, pivot, write, ret2csu, one_gadget
binoracle heap ./binary          # confirm heap corruption (double-free/overflow) by execution
binoracle fmtstring ./binary     # format string: %n write, GOT overwrite, canary/PIE leak helper
binoracle shellcode ./binary     # shellcode gen with bad-char filtering
binoracle fuzz ./binary          # harness template, or --run to drive AFL coverage-guided fuzzing
binoracle hunt --dynamic ./binary  # enable gdb/lldb crash triage while hunting
binoracle diff ./v1_binary ./v2_binary  # patch diff + N-day analysis
binoracle secrets ./binary       # IOC scan: URLs, credentials, keys, high-entropy tokens
binoracle verify ./binary --reach 0x401176  # deterministic reachability proof with angr</code></pre>

    <h2 id="reports">Reports</h2>
    <p>Every CVE investigation and binary analysis writes a self-contained HTML report to disk. Reports are single-file HTML with embedded CSS. No external dependencies are required to view them.</p>
    <table>
      <thead><tr><th>Section</th><th>Contents</th></tr></thead>
      <tbody>
        <tr><td>Executive summary</td><td>CVSS score, severity rating, affected component and version</td></tr>
        <tr><td>Hypothesis</td><td>Full LLM reasoning chain showing how the exploit was derived</td></tr>
        <tr><td>Lab</td><td>Docker Compose specification, service versions, network configuration</td></tr>
        <tr><td>Evidence</td><td>Playwright screenshots captured at each verification step</td></tr>
        <tr><td>PoC</td><td>Complete, runnable curl / Python / pwntools exploit code</td></tr>
        <tr><td>Remediation</td><td>Specific fix guidance with before/after code examples</td></tr>
      </tbody>
    </table>
    <pre><code># Write to a specific HTML file (with embedded Playwright screenshots)
binoracle cve CVE-2025-27516 --html ./reports/CVE-2025-27516.html

# Batch with output directory
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 --html-dir ./reports/ --parallel 2</code></pre>

    <h2 id="mcp-server">MCP Integration</h2>
    <p>bin0racle exposes its full toolkit as an MCP server, making all analysis capabilities available to any MCP-compatible client: Claude Desktop, Cursor, Zed, and others. The server runs locally and does not require network access.</p>
    <pre><code>binoracle mcp</code></pre>
    <p>Add to your client configuration:</p>
    <pre><code>{{
  "mcpServers": {{
    "binoracle": {{
      "command": "binoracle",
      "args": ["mcp"]
    }}
  }}
}}</code></pre>
    <details>
      <summary>Example MCP tools ({_mcp_tool_count or "~100"} total, see the full reference)</summary>
      <p style="margin-top:.75rem;line-height:2">
        <code>triage</code> <code>hunt</code> <code>primitives</code> <code>analyze_chains</code> <code>rop_arsenal</code> <code>autopwn</code> <code>decompile_native</code> <code>open_binary</code> <code>identify_artifact</code> <code>investigate_cve</code> <code>scan</code> <code>scan_iocs</code> <code>inspect_elf_layout</code> <code>inspect_pe</code> <code>inspect_apk</code> <code>inspect_macho</code> <code>inspect_dotnet_assembly</code> <code>inspect_wasm_artifact</code> <code>inspect_sqlite_database</code> <code>inspect_evm_bytecode</code> <code>autofuzz_afl</code> <code>dynamic_adb</code> <code>dynamic_frida</code> <code>dynamic_browser</code> <code>inspect_core_dump</code> <code>one_gadget</code> <code>cve_chain</code> <code>kernel_exploit_chain</code> <code>firmware_analyze</code> <code>kb_search</code> <code>finetune_dataset</code> <code>regression_diff</code>
        … and {max(_mcp_tool_count - 32, 0) if _mcp_tool_count else "more"} more covering Java/JAR, HAR, ASAR, plist, Go/Rust binaries, Flutter/Dart AOT, JS/Electron, call graphs, xrefs, and the evidence ledger. See the <a href="mcp-tools.html">MCP Tools Reference</a> for the full, curated table.
      </p>
    </details>

    <h2 id="cli-reference">CLI Reference</h2>
    <table>
      <thead><tr><th>Command</th><th>Description</th></tr></thead>
      <tbody>{cmd_trs}</tbody>
    </table>

    <h2 id="installation">Installation</h2>
    <p>bin0racle is not published on PyPI yet. Install from source:</p>
    <pre><code>git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt</code></pre>
    <p>Optional dependency sets (declared in <code>pyproject.toml</code>) install additional backends:</p>
    <pre><code>pip install -e ".[elf]"         # pyelftools extras
pip install -e ".[pwn]"         # pwntools + capstone (ROP/gadget search, disassembly)
pip install -e ".[symbolic]"    # angr symbolic execution
pip install -e ".[screenshots]" # Playwright for CVE report screenshots
pip install -e ".[all]"         # every optional backend</code></pre>

    <table>
      <thead><tr><th></th><th>Minimum</th><th>Recommended</th></tr></thead>
      <tbody>
        <tr><td>Python</td><td>3.10</td><td>3.12</td></tr>
        <tr><td>RAM</td><td>8 GB</td><td>16 GB</td></tr>
        <tr><td>Docker</td><td>20.x</td><td>25.x</td></tr>
        <tr><td>Ollama</td><td>0.3</td><td>latest</td></tr>
        <tr><td>GPU</td><td>&mdash;</td><td>8 GB VRAM (Qwen 7B quantized)</td></tr>
      </tbody>
    </table>

    <h2 id="configuration">Configuration</h2>
    <p>All configuration is via environment variables. No configuration file is required.</p>
    <table>
      <thead><tr><th>Variable</th><th>Default</th><th>Description</th></tr></thead>
      <tbody>
        <tr><td><code>BINORACLE_BACKEND</code></td><td><code>ollama</code></td><td>LLM backend: <code>ollama</code> (default) or <code>openai</code> for any OpenAI-compatible endpoint (incl. Ollama's own compat API)</td></tr>
        <tr><td><code>BINORACLE_BASE_URL</code></td><td><em>none</em></td><td>LLM API base URL (e.g. http://127.0.0.1:11434/v1)</td></tr>
        <tr><td><code>BINORACLE_MODEL</code></td><td><code>qwen2.5-coder:7b</code></td><td>Model identifier</td></tr>
        <tr><td><code>BINORACLE_API_KEY</code></td><td><code>local</code></td><td>API key: the placeholder default is accepted by Ollama; set a real key only for cloud backends</td></tr>
        <tr><td><code>BINORACLE_LANG</code></td><td><code>es</code></td><td>Report language: <code>es</code> or <code>en</code></td></tr>
      </tbody>
    </table>
    <pre><code># Local Ollama (recommended, fully offline)
export BINORACLE_BACKEND=openai   # "openai" names the wire protocol Ollama speaks locally, not OpenAI's service
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b

# OpenAI-compatible cloud backend (optional, NOT used by the Ollama setup above)
export BINORACLE_BASE_URL=https://api.openai.com/v1
export BINORACLE_API_KEY=sk-...
export BINORACLE_MODEL=gpt-4o-mini

# English reports
export BINORACLE_LANG=en</code></pre>

    <h2 id="architecture">Architecture</h2>
    <img src="assets/architecture.svg" alt="bin0racle architecture diagram" style="width:100%;border-radius:var(--r);border:1px solid var(--brd);margin:1rem 0;">

    <h2 id="corpus">Practice Corpus</h2>
    <p>The repository includes 40+ intentionally vulnerable binaries for local exploitation practice. Each binary is built with a specific vulnerability and mitigations set to exercise a particular technique.</p>
    <pre><code># Build all samples (requires Docker or gcc)
samples/build.sh

# Run the exploit chain against a sample
binoracle autopwn samples/bin/ret2libc
binoracle autopwn samples/bin/fastbindup
binoracle autopwn samples/bin/hof
binoracle autopwn samples/bin/fmtstring
binoracle autopwn samples/bin/srop</code></pre>
    <p>Techniques covered: ret2win, ret2libc, SROP, tcache dup, fastbin dup, UAF, format string GOT overwrite, canary leak, PIE leak, CSU chain, DL-resolve, heap botcake, house-of-orange, unsafe-unlink, stack pivot, IO_FILE, callhijack, dlresolve32.</p>

    <h2 id="roadmap">Roadmap</h2>
    <p>Several of these are already shipped as real CLI commands (kernel exploit chains, firmware analysis, multi-CVE chains, CVSS v4, Burp Suite MCP bridge, JEB decompiler): see the <a href="#cli-reference">CLI Reference</a>. For detailed status, target version and effort estimate per item, see the <a href="roadmap.html">full Roadmap</a> (generated directly from <code>ROADMAP.md</code>, the project's real source of truth).</p>

  </main>
</div>"""
    return shell("bin0racle: autonomous security research tool", "index", body, lang_other=("ES", "index-es.html"))

# ---------------------------------------------------------------------------
# Doc page renderer
# ---------------------------------------------------------------------------
def doc_page(source_path, title, current, lang_other=None):
    with open(source_path, encoding="utf-8") as f:
        raw = f.read()

    # Strip <div align="center"> wrappers: they're GitHub-only presentational
    # markup that prevents the markdown library from processing the content inside.
    raw = re.sub(r'<div[^>]*>\n', '', raw)
    raw = re.sub(r'</div>\n?', '', raw)
    # Remove standalone logo <img> tags at the top (we show it in the nav already)
    raw = re.sub(r'<img[^>]*logo\.svg[^>]*>\n?', '', raw)

    converter = md.Markdown(extensions=["tables", "fenced_code", "toc", "md_in_html"])
    html_body = converter.convert(raw)
    toc = converter.toc  # type: ignore

    sidebar = f"""
<aside class="doc-sidebar">
  <h4>On this page</h4>
  {toc if toc else ""}
  <h4 style="margin-top:1.5rem;">Navigation</h4>
  <a href="index.html">Home</a>
  <a href="index-es.html">Docs (ES)</a>
  <a href="roadmap.html">Roadmap</a>
  <a href="https://github.com/beafn28/binoracle" target="_blank" rel="noopener">GitHub</a>
</aside>"""

    body = f"""
<div class="doc-layout">
  {sidebar}
  <main class="doc-content">
    {html_body}
  </main>
</div>"""
    return shell(title, current, body, lang_other=lang_other)

# ---------------------------------------------------------------------------
# Spanish wiki home (pure HTML, avoids markdown conversion issues)
# ---------------------------------------------------------------------------
def docs_es_page():
    # Misma fuente en vivo que index_page() -- ver su comentario arriba de la llamada:
    # evita exactamente la staleness que tuvo el "52/79" de ROADMAP.md (arreglado 2026-12-06).
    _cve_rows = _load_cve_results()
    _cve_total = len(_cve_rows)
    _cve_verified = sum(1 for r in _cve_rows if r["verified"])
    _cve_rate = round(100 * _cve_verified / _cve_total, 1) if _cve_total else 0.0
    _mcp_tool_count = _count_mcp_tools()
    vuln_rows_es = [
        ("SSTI", "Jinja2, Twig, Smarty", "sí"),
        ("SQLi (GET / POST / JSON / cabecera)", "Python, Ruby, PHP, Java", "sí"),
        ("Path traversal / LFI", "Python, Ruby, Node, httpd", "sí"),
        ("RCE / inyección de comandos", "Python, Ruby, Node", "sí"),
        ("XSS (reflejado / almacenado)", "Python, Node", "sí"),
        ("SSRF", "Python, Node", "sí"),
        ("XXE", "Java / Maven", "sí"),
        ("Deserialización", "Java, Ruby (Marshal)", "sí"),
        ("Bypass de autenticación / IDOR", "Python, Ruby, Node", "sí"),
        ("Subida de ficheros / webshell", "Python", "sí"),
        ("Redirección abierta", "Python, Ruby, Node", "sí"),
        ("CSRF", "Python, Ruby", "sí"),
        ("Plugins WordPress (cualquier slug público de wordpress.org)", "WP Docker", "sí"),
        ("Extensiones Joomla", "Joomla Docker", "sí"),
        ("Módulos Drupal", "Drupal Docker", "sí"),
        ("Apache httpd", "httpd Docker", "sí"),
        ("Spring / Struts / Log4j", "Maven", "sí"),
        ("Paquetes PHP Composer", "PHP Docker", "sí"),
        ("npm / Node.js / Next.js / h3 / Nuxt", "Node Docker", "sí"),
        ("Gems Ruby (Rails, Rack, Sinatra)", "Ruby Docker", "sí"),
        ("Ghost CMS", "Ghost Docker", "sí"),
        ("Directus (headless CMS)", "Directus Docker", "sí"),
        ("Strapi (headless CMS)", "Strapi Docker", "sí"),
    ]
    vuln_trs = "\n".join(
        f'<tr><td>{cls}</td><td><code>{eco}</code></td><td class="cmp-yes">{poc}</td></tr>'
        for cls, eco, poc in vuln_rows_es
    )

    exploit_rows_es = [
        ("Stack", "ret2win, ret2libc, ret2plt, ret2csu, SROP (x86-64/x86-32/aarch64), stack pivot, cadenas ROP"),
        ("Heap", "tcache dup, fastbin dup, UAF, double-free, House-of-Force/Spirit/Orange/Mind, large-bin attack, Botcake"),
        ("Format string", "escritura arbitraria con %n, sobrescritura GOT, fuga de canary, fuga de PIE"),
        ("Bajo nivel", "shellcode (NX off), limpieza de bad-chars, exploit IO_FILE, DL-resolve, secuestro GOT"),
        ("Bypass de canary", "fuga + reutilización, fuerza bruta en fork"),
        ("Bypass de PIE", "sobrescritura parcial, cadena de fugas"),
    ]
    exploit_trs = "\n".join(
        f"<tr><td><strong>{fam}</strong></td><td>{tech}</td></tr>"
        for fam, tech in exploit_rows_es
    )

    format_rows_es = [
        ("ELF (x86-64 / x86 / ARM / MIPS / RISC-V)", "radare2, pyelftools, pwntools, angr, pwndbg"),
        ("PE / PE+ (Windows)", "pefile, LIEF, radare2"),
        ("Mach-O (macOS / iOS)", "LIEF, radare2"),
        ("APK / DEX (Android)", "apktool, jadx, androguard"),
        ("Ensamblados .NET", "dnlib, ILSpy"),
        ("Binarios Go", "go-dis, recuperación de símbolos"),
        ("Binarios Rust", "LIEF + demangling de símbolos"),
        ("Módulos WASM", "wabt, binaryen"),
        ("Bytecode EVM", "pyevmasm"),
        ("Bases de datos SQLite", "sqlite3 schema + volcado de datos"),
    ]
    format_trs = "\n".join(
        f"<tr><td>{fmt}</td><td>{be}</td></tr>"
        for fmt, be in format_rows_es
    )

    cmd_groups_es = [
        ("Investigación de CVEs", [
            ("cve &lt;CVE&gt;", "Atajo: investigación autónoma completa con logs estructurados en tiempo real"),
            ("investigate &lt;CVE&gt;", "Pipeline autónomo completo para un CVE"),
            ("investigate-batch &lt;CVE...&gt;", "Pipeline en paralelo sobre varios CVEs"),
            ("cve-chain &lt;CVE...&gt;", "Cadena de explotación multi-CVE (análisis de pivotes)"),
            ("cveplan &lt;CVE&gt;", "Esquema de explotación desde la descripción, sin lab"),
        ]),
        ("Triaje y análisis estático de binarios", [
            ("triage", "Mitigaciones, símbolos, importaciones, secciones (sin modelo)"),
            ("identify", "Detecta el formato de un fichero y lo enruta al lector correcto"),
            ("elf / pe / macho", "Layout estático + mitigaciones específicas por formato"),
            ("apk / dotnet / js / wasm", "Inspección estática Android / .NET / JS-Electron / WASM"),
            ("java / har / sqlite / evm", "Inspección de JAR, captura HAR, BD SQLite, bytecode EVM"),
            ("go / rust", "Build-info / heurísticas para binarios Go y Rust"),
            ("secrets", "Escanea cualquier artefacto en busca de IOCs/secretos embebidos"),
        ]),
        ("Desarrollo de exploits", [
            ("autopwn / autopoc", "Prueba combinaciones de explotación / genera+verifica ret2win en sandbox"),
            ("rop / gadgets / arsenal", "Cadena ROP, búsqueda de gadgets, mejor gadget por registro"),
            ("shellcode", "Genera shellcode (execve, cat) con pwntools"),
            ("heap", "Confirma corrupción heap (double-free/overflow) por ejecución"),
            ("fmtstring", "Ayudante de fuga/escritura por format string"),
            ("cyclic / exploit-skeleton", "Patrón De Bruijn/offset, generador de esqueleto pwntools"),
        ]),
        ("Análisis dinámico y fuzzing", [
            ("dynamic", "Análisis en tiempo de ejecución: adb/frida/navegador en vivo"),
            ("fuzz / autofuzz", "Generador de harness de fuzzing / descubrimiento autónomo de crashes"),
            ("verify", "Prueba determinista de alcanzabilidad con angr"),
        ]),
        ("Asistencia de ingeniería inversa", [
            ("explain &lt;fn&gt;", "Explica una función, fundamentado en su desensamblado"),
            ("ask / chat", "Preguntas fundamentadas o REPL interactivo sobre un binario"),
            ("diff", "Diff de parche entre dos binarios (análisis N-day)"),
            ("audit", "El LLM local audita y explota el binario de forma autónoma"),
        ]),
        ("Base de conocimiento (RAG)", [
            ("rag", "Muestra o activa las capas de recuperación RAG"),
            ("kb &lt;consulta&gt;", "Consulta la base de conocimiento local de explotación"),
            ("learn &lt;dir&gt;", "Indexa una carpeta de skills/docs en la base de conocimiento"),
        ]),
        ("Kernel y firmware", [
            ("kernel-exploit [CVE]", "Generador de esqueleto de exploit para primitivas de kernel"),
            ("firmware &lt;imagen&gt;", "Extrae y analiza una imagen de firmware"),
        ]),
        ("Interfaces e informes", [
            ("web", "Interfaz web local con streaming de logs y exportación PDF"),
            ("mcp", "Servidor MCP sobre stdio"),
            ("view &lt;binario&gt;", "Informe HTML interactivo, abierto en el navegador"),
            ("report &lt;binario&gt;", "Informe markdown desde una sesión guardada"),
        ]),
    ]
    cmd_trs = "\n".join(
        f'<tr><td colspan="2" style="font-weight:600;padding-top:14px">{group}</td></tr>\n'
        + "\n".join(f"<tr><td><code>{cmd}</code></td><td>{desc}</td></tr>"
                     for cmd, desc in rows)
        for group, rows in cmd_groups_es
    )


    body = f"""
<div class="doc-layout">
  {wiki_sidebar("docs", "es")}
  <main class="doc-content">

    <section class="hero">
      <span class="hero-eyebrow">Investigación autónoma de exploits &middot; 100% local</span>
      <h1 id="descripcion">bin0racle</h1>
      <p class="page-lead">Herramienta de investigación autónoma de exploits CVE y reversing binario. Todo el análisis se ejecuta localmente. Ningún dato sale de tu máquina.</p>
      <div class="hero-actions">
        <a class="btn btn-primary" href="#instalacion">{ico('zap')} Inicio rápido</a>
        <a class="btn btn-ghost" href="https://github.com/beafn28/binoracle" target="_blank" rel="noopener">{ico('github')} Ver en GitHub</a>
      </div>
      <div class="doc-metrics">
        <div class="doc-metric"><div class="metric-value">20+</div><div class="metric-label">Clases CVE</div></div>
        <div class="doc-metric"><div class="metric-value">50+</div><div class="metric-label">Técnicas de exploit</div></div>
        <div class="doc-metric"><div class="metric-value">10</div><div class="metric-label">Formatos binarios</div></div>
        <div class="doc-metric"><div class="metric-value">~100</div><div class="metric-label">Herramientas MCP</div></div>
        <div class="doc-metric"><div class="metric-value">40+</div><div class="metric-label">Muestras de práctica</div></div>
        <div class="doc-metric"><div class="metric-value">{_cve_rate}%</div><div class="metric-label">Tasa verif. CVE</div></div>
      </div>
    </section>

    <div class="doc-callout danger">
      <strong>Aviso legal.</strong> bin0racle es una herramienta de investigación y educación. Todos los laboratorios CVE se ejecutan contra contenedores Docker que tú aprovisionas localmente en tu propia máquina. No la uses contra sistemas que no sean tuyos o para los que no dispongas de autorización escrita explícita.
    </div>

    <h2 id="instalacion">Instalación</h2>
    <p>Requisitos previos: Python 3.10+, Docker 20.x+, Ollama 0.3+.</p>
    <pre><code># 1. Instalar binoracle (aún no está en PyPI, instalar desde el código fuente)
git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt

# 2. Instalar Ollama y descargar el modelo (Linux / macOS)
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5-coder:7b

# 3. Configurar el backend LLM
export BINORACLE_BACKEND=openai   # solo el nombre del protocolo -- apunta a Ollama local, no a la API de OpenAI
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b

# 4. Investigar un CVE con el motor autónomo
binoracle cve CVE-2025-27516

# 5. Analizar un binario
binoracle triage ./binario_objetivo</code></pre>

    <div class="doc-callout tip">
      <strong>Configuración persistente.</strong> Añade las tres líneas <code>export</code> a <code>~/.bashrc</code> o <code>~/.zshrc</code> para que persistan entre reinicios de sesión.
    </div>

    <h2 id="dos-motores">Dos motores</h2>
    <p>bin0racle expone dos pipelines de análisis independientes que pueden usarse por separado o en combinación.</p>
    <div class="doc-two-col">
      <div>
        <h4>Motor CVE</h4>
        <p>Recibe un identificador CVE. Obtiene el descriptor de NVD y se lo pasa a un LLM local que genera hipótesis de exploit de forma autónoma. Levanta un laboratorio Docker Compose efímero, ejecuta el PoC, registra capturas de pantalla Playwright en cada paso de verificación y escribe un informe HTML autocontenido en disco.</p>
        <p>Ningún dato se envía a servicios externos. El LLM se ejecuta íntegramente en tu máquina mediante Ollama.</p>
        <pre><code>binoracle cve CVE-2025-27516
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334</code></pre>
      </div>
      <div>
        <h4>Motor RE Binario</h4>
        <p>Recibe un fichero binario. Ejecuta análisis estático (símbolos, importaciones, secciones, mitigaciones), opcionalmente trazado dinámico, alimenta el código decompilado al LLM que selecciona la técnica de exploit y genera un script pwntools funcional. Genera un informe HTML con la cadena de razonamiento completa.</p>
        <p>Compatible con ELF, PE, Mach-O, APK, WASM, Go, Rust, .NET, EVM y SQLite.</p>
        <pre><code>binoracle triage  ./binario
binoracle autopwn ./binario</code></pre>
      </div>
    </div>

    <h2 id="motor-cve">Motor CVE</h2>
    <p>El motor CVE es un pipeline de desarrollo de exploits completamente autónomo. Recibe un identificador CVE y, sin ninguna pista aportada por el analista, deriva una prueba de concepto funcional, la verifica en un laboratorio Docker aislado, y emite un informe HTML autocontenido con capturas Playwright.</p>

    <pre class="doc-pipeline"> NVD / NIST          LLM local           Código fuente       Lab Docker         Playwright          Informe HTML
 Descriptor CVE  --&gt;  Qwen 2.5 Coder  --&gt;  scanner estático --&gt;  entorno efímero  --&gt;  capturas       --&gt;  solo en disco
                      sin pistas           determinista         Docker Compose      cada paso           HTML+CSS</pre>

    <h3 id="motor-como">Cómo funciona: 7 etapas</h3>
    <table>
      <thead><tr><th>Etapa</th><th>Qué ocurre</th><th>Componente</th></tr></thead>
      <tbody>
        <tr>
          <td><strong>1 · Consulta NVD</strong></td>
          <td>Obtiene el registro del CVE (puntuación CVSS, versión afectada, descripción en lenguaje natural) de NIST/NVD, además de cualquier advisory de GitHub o entrada de Exploit-DB encontrada públicamente.</td>
          <td><code>cve_agent.py</code></td>
        </tr>
        <tr>
          <td><strong>2 · Hipótesis del LLM</strong></td>
          <td>El LLM local lee la descripción en crudo y propone un plan de explotación estructurado: clase de vulnerabilidad (SSTI, SQLi, XSS, RCE…), endpoint o parámetro afectado, estrategia de payload, y qué scaffolder Docker aprovisionar. Ningún prompt humano guía este paso.</td>
          <td><code>cve_agent.py</code></td>
        </tr>
        <tr>
          <td><strong>3 · Descarga del código fuente</strong></td>
          <td>El motor descarga la versión exacta vulnerable del paquete (plugin de WordPress, paquete PyPI/npm/Composer/RubyGems, o CMS) desde su registro público y lo cachea localmente.</td>
          <td><code>cve_agent.py</code></td>
        </tr>
        <tr>
          <td><strong>4 · Scanner determinista</strong></td>
          <td>Un scanner estático lee el código fuente (sin LLM en este paso) y traza la ruta de inyección de forma determinista: localiza el endpoint REST/AJAX, la escritura en BD, el contexto de renderizado (href, html, js_innerHTML, url, js_string), y deriva la transformación exacta del payload necesaria (p.ej. codificar en base64 para la API REST de WP). Esta capa detecta contextos de renderizado que el LLM podría pasar por alto.</td>
          <td><code>websource.py</code></td>
        </tr>
        <tr>
          <td><strong>5 · Laboratorio Docker</strong></td>
          <td>Levanta un entorno Docker Compose efímero específico del CVE: la versión correcta del CMS, la BD correcta, el plugin o paquete correcto. Scaffolders dedicados cubren WordPress (100+ plugins), Ghost, Directus y Strapi. Para CVEs de WordPress: instalación de wp-cli, activación del plugin, creación de usuario admin/subscriber; cuando un plugin rompe el flujo de autenticación HTTP, un fallback por cookie de WP-CLI genera cookies de sesión directamente; los endpoints AJAX que devuelven <code>0</code> disparan generación automática de nonce y reintento. El laboratorio se desmonta automáticamente al terminar.</td>
          <td><code>wpverify.py</code></td>
        </tr>
        <tr>
          <td><strong>6 · Verificación con navegador headless</strong></td>
          <td>Playwright controla una instancia real de Chromium para ejecutar el exploit: inyecta payloads vía el endpoint REST/AJAX como usuario de bajo privilegio, luego carga la vista de admin y comprueba si el XSS se dispara (marcador en document.title), si el SQLi filtra datos, o si el SSRF alcanza el host interno. Captura una pantalla en cada paso de verificación.</td>
          <td><code>wpverify.py</code></td>
        </tr>
        <tr>
          <td><strong>7 · Informe</strong></td>
          <td>Emite un informe HTML autocontenido a disco: resumen ejecutivo, puntuación CVSS, cadena completa de razonamiento del LLM, payload ganador, capturas Playwright paso a paso, PoC completo en curl / Python, y guía de remediación.</td>
          <td><code>report.py</code></td>
        </tr>
      </tbody>
    </table>

    <div class="doc-callout tip">
      <strong>Scanner determinista vs. LLM.</strong> Las dos capas se complementan. El LLM identifica la clase de vulnerabilidad y la superficie de ataque aproximada. El scanner determinista lee el código fuente real para encontrar el endpoint exacto, la tabla de BD, el nombre de columna, la transformación del payload, y el contexto de renderizado, sin alucinar. Solo la salida del scanner se usa para el intento de explotación real.
    </div>

    <h3 id="motor-vuln-clases">Clases de vulnerabilidad soportadas</h3>
    <table>
      <thead><tr><th>Clase</th><th>Ecosistemas</th><th>Auto PoC</th></tr></thead>
      <tbody>{vuln_trs}</tbody>
    </table>

    <h3 id="motor-comandos">Comandos</h3>
    <pre><code># CVE individual, idioma por defecto (español)
binoracle cve CVE-2025-27516

# CVE individual, informe en inglés
binoracle cve CVE-2025-27516 --lang en

# CVE individual, escribir informe HTML en fichero
binoracle cve CVE-2025-27516 --html ./informes/CVE-2025-27516.html

# Lote paralelizado (3 en paralelo, presupuesto 500 s por CVE)
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 CVE-2025-59681 --parallel 3 --budget 500 --chain

# Lote con directorio de salida
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 --html-dir ./informes/ --parallel 2</code></pre>

    <h2 id="benchmark">Tasa de verificación CVE</h2>
    <p>bin0racle se ha ejecutado sobre un corpus de {_cve_total} CVEs que abarca plugins de WordPress, frameworks Python, CMS Node.js / Ruby y objetivos Docker genéricos. Cada resultado exige un artefacto concreto en un laboratorio Docker aislado (datos extraídos para SQLi, código ejecutado para RCE, marcador disparado para XSS, recurso interno recuperado para SSRF) -- nunca se acepta un código de estado HTTP ni la propia confianza declarada del LLM como prueba. El listado completo, incluyendo cada CVE que NO se verificó y por qué, está en la página de <a href="cve-results-es.html">Resultados de CVEs</a>.</p>

    <div class="doc-metrics">
      <div class="doc-metric"><div class="metric-value">{_cve_total}</div><div class="metric-label">CVEs en corpus</div></div>
      <div class="doc-metric"><div class="metric-value">{_cve_verified}</div><div class="metric-label">Verificados</div></div>
      <div class="doc-metric"><div class="metric-value">{_cve_rate}%</div><div class="metric-label">Tasa de verificación</div></div>
      <div class="doc-metric"><div class="metric-value">$0</div><div class="metric-label">Coste por CVE</div></div>
    </div>

    <table>
      <thead><tr><th>Herramienta</th><th>Corpus CVE</th><th>Tasa verif.</th><th>Coste / CVE</th><th>Ejecución local</th></tr></thead>
      <tbody>
        <tr>
          <td><strong>bin0racle</strong></td>
          <td>{_cve_total} (plugins WP, Django, Flask, Ghost, Directus, Strapi, Ruby, Rack…)</td>
          <td class="cmp-yes">{_cve_rate} %</td>
          <td class="cmp-yes">$0 (Qwen 2.5 Coder via Ollama)</td>
          <td class="cmp-yes">sí</td>
        </tr>
        <tr>
          <td>CVE-Genie</td>
          <td>100 (aplicaciones web)</td>
          <td>51 %</td>
          <td>$2,77 (GPT-4o)</td>
          <td class="cmp-no">no</td>
        </tr>
      </tbody>
    </table>

    <div class="doc-callout tip">
      <strong>Metodología y matices.</strong> Cada resultado de bin0racle exige un artefacto concreto, nunca un código HTTP o un mensaje de error por sí solo. La fila de CVE-Genie se incluye como contexto, no como una comparación directa: los dos corpus son distintos ({_cve_total} objetivos mayormente de WordPress aquí frente a 100 aplicaciones web generales allí), la mezcla de clases de vulnerabilidad difiere, y "verificado" puede no estar definido de forma idéntica entre ambos proyectos -- trata la comparación como orientativa, no como un benchmark controlado.
    </div>

    <h2 id="motor-re-binario">Motor RE Binario: Reversing y Explotación</h2>
    <p>El motor RE binario toma un fichero binario y produce autónomamente una cadena de exploit, salida decompilada con anotaciones del LLM, y un informe HTML estructurado. Cubre 50+ técnicas de exploit en todos los formatos binarios principales. Todo el análisis se ejecuta localmente. El binario nunca se sube a ningún sitio.</p>

    <pre class="doc-pipeline"> Binario de entrada
     │
     ├── 1 · Triaje estático ── checksec, símbolos, importaciones, layout de secciones, escaneo de entropía
     │
     ├── 2 · Decompilación multi-backend ── Ghidra / radare2 / angr / pwndbg (auto-seleccionado)
     │                                        + anotación LLM del pseudocódigo decompilado
     │
     ├── 3 · Detección de patrones de vuln ── análisis de taint, sinks peligrosos, llamadas format-string,
     │                                         overflows de enteros, patrones UAF, pistas de stack smashing
     │
     ├── 4 · Selección de técnica ── el LLM elige la primitiva correcta según las mitigaciones
     │                                (NX/PIE/RELRO/canary) y los gadgets disponibles
     │
     ├── 5 · Dinámico (opcional) ── automatización strace / ltrace / gdb, triaje de crashes
     │
     └── 6 · Generación de exploit ── script pwntools, cadenas de gadgets, shellcode (filtrado de bad-chars)
                                        + informe HTML autocontenido</pre>

    <h3 id="motor-re-analisis">Tipos de análisis</h3>
    <table>
      <thead><tr><th>Tipo</th><th>Comando</th><th>Qué produce</th></tr></thead>
      <tbody>
        <tr><td><strong>Triaje estático</strong></td><td><code>binoracle triage</code></td><td>Estado de NX, PIE, RELRO, canary, Fortify, CFI; tabla de símbolos; funciones importadas; layout de secciones; escaneo de entropía para regiones empaquetadas/cifradas (sin necesitar modelo)</td></tr>
        <tr><td><strong>Decompilación</strong></td><td><code>binoracle audit</code> / <code>view</code></td><td>Salida pseudo-C de Ghidra, radare2, angr y/o pwndbg como parte de la auditoría autónoma; anotada por el LLM para resaltar patrones peligrosos (gets, strcpy, printf, malloc/free, memcpy con tamaño controlado por el atacante)</td></tr>
        <tr><td><strong>Búsqueda de vulns</strong></td><td><code>binoracle hunt</code></td><td>Encuentra hipótesis de vulnerabilidad y las verifica contra el registro de oráculos (grounding); señala sinks alcanzables, tamaños de buffer controlados, y argumentos de format-string</td></tr>
        <tr><td><strong>Traza dinámica</strong></td><td><code>binoracle hunt --dynamic</code></td><td>Triaje de crashes con gdb (Linux) / lldb (macOS), volcado de registros y backtrace, usado por el bucle del agente y autofuzz para confirmar un input que crashea; <code>binoracle dynamic</code> es un comando separado para observación adb/Frida/navegador en vivo, no traza con debugger local</td></tr>
        <tr><td><strong>Fuzzing</strong></td><td><code>binoracle fuzz</code></td><td>Generador de plantilla/harness por defecto; <code>--run</code> construye y ejecuta afl-fuzz (guiado por cobertura) y retroalimenta cualquier crash para su confirmación</td></tr>
        <tr><td><strong>Auditoría de hardening</strong></td><td><code>binoracle triage</code></td><td>La parte de mitigaciones de la salida de triage: inventario completo de NX/PIE/RELRO/canary/Fortify/CFI (la selección de técnica de bypass es tarea del LLM dentro de <code>autopwn</code>/<code>audit</code>, no un comando separado)</td></tr>
        <tr><td><strong>Patch diff / N-day</strong></td><td><code>binoracle diff</code></td><td>Diff binario entre dos versiones; resalta funciones nuevas/eliminadas y bloques básicos modificados; aísla la vulnerabilidad parcheada para análisis N-day</td></tr>
        <tr><td><strong>Escaneo IOC</strong></td><td><code>binoracle secrets</code></td><td>Escanea cualquier artefacto en busca de IOCs/secretos embebidos: URLs, credenciales, claves, tokens de alta entropía</td></tr>
        <tr><td><strong>Auditoría completa</strong></td><td><code>binoracle audit</code></td><td>Deja que el LLM local audite (y, cuando aplica, explote) el binario de forma autónoma, combinando todos los oráculos estáticos en una pasada + informe de síntesis del LLM</td></tr>
      </tbody>
    </table>

    <h3 id="motor-re-explotacion">Generación de cadena de exploit</h3>
    <p>El motor selecciona una primitiva de explotación según las mitigaciones detectadas y los gadgets disponibles, y genera un script pwntools completo.</p>
    <table>
      <thead><tr><th>Familia</th><th>Técnicas</th></tr></thead>
      <tbody>{exploit_trs}</tbody>
    </table>

    <div class="doc-callout tip">
      <strong>Lógica de selección de técnica.</strong> El LLM lee el informe de mitigaciones y la salida decompilada juntos. Si NX está activo usa ROP; si PIE está activo añade primero un gadget de leak; si hay canary busca una fuga por format-string o fuerza bruta por fork; si el allocator de heap es ptmalloc selecciona la variante House-of-X correcta según la versión de libc. El script pwntools se emite con comentarios inline que explican cada paso.
    </div>

    <h3 id="motor-re-formatos">Formatos soportados</h3>
    <table>
      <thead><tr><th>Formato</th><th>Backends de análisis</th></tr></thead>
      <tbody>{format_trs}</tbody>
    </table>

    <h3 id="motor-re-comandos">Comandos</h3>
    <pre><code>binoracle triage ./binario        # triaje estático: mitigaciones, símbolos, importaciones, secciones
binoracle audit ./binario         # decompila + todos los oráculos estáticos + síntesis LLM (y explotación)
binoracle hunt ./binario          # busca y verifica hipótesis de vulnerabilidad contra los oráculos
binoracle autopwn ./binario       # cadena de exploit completa, técnica auto-seleccionada, verificada por ejecución
binoracle rop ./binario           # búsqueda de gadgets ROP + síntesis de cadenas
binoracle arsenal ./binario       # mejor gadget ROP por registro, syscall, pivot, write, ret2csu, one_gadget
binoracle heap ./binario          # confirma corrupción heap (double-free/overflow) por ejecución
binoracle fmtstring ./binario     # format string: escritura %n, sobrescritura GOT, ayudante de fuga canary/PIE
binoracle shellcode ./binario     # generación de shellcode con filtrado de bad-chars
binoracle fuzz ./binario          # plantilla de harness, o --run para ejecutar fuzzing guiado por cobertura con AFL
binoracle hunt --dynamic ./binario  # activa el triaje de crashes con gdb/lldb durante la búsqueda
binoracle diff ./v1_binario ./v2_binario  # patch diff + análisis N-day
binoracle secrets ./binario       # escaneo IOC: URLs, credenciales, claves, tokens de alta entropía
binoracle verify ./binario --reach 0x401176  # prueba determinista de alcanzabilidad con angr</code></pre>

    <h2 id="informes">Informes</h2>
    <p>Cada investigación CVE y cada análisis binario escribe un informe HTML autocontenido en disco. Los informes son ficheros HTML únicos con CSS embebido. No requieren dependencias externas para visualizarlos.</p>
    <table>
      <thead><tr><th>Sección</th><th>Contenido</th></tr></thead>
      <tbody>
        <tr><td>Resumen ejecutivo</td><td>Puntuación CVSS, severidad, componente y versión afectados</td></tr>
        <tr><td>Hipótesis</td><td>Cadena de razonamiento completa del LLM mostrando cómo se derivó el exploit</td></tr>
        <tr><td>Laboratorio</td><td>Especificación Docker Compose, versiones de servicios, configuración de red</td></tr>
        <tr><td>Evidencia</td><td>Capturas de pantalla Playwright tomadas en cada paso de verificación</td></tr>
        <tr><td>PoC</td><td>Código de exploit completo y ejecutable: curl / Python / pwntools</td></tr>
        <tr><td>Remediación</td><td>Guía de corrección específica con ejemplos de código antes/después</td></tr>
      </tbody>
    </table>
    <pre><code># Escribir informe HTML en fichero (con capturas Playwright embebidas)
binoracle cve CVE-2025-27516 --html ./informes/CVE-2025-27516.html

# Lote con directorio de salida
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 --html-dir ./informes/ --parallel 2</code></pre>

    <h2 id="integracion-mcp">Integración MCP</h2>
    <p>bin0racle expone su conjunto completo de herramientas como servidor MCP, poniendo todas las capacidades de análisis a disposición de cualquier cliente compatible: Claude Desktop, Cursor, Zed y otros. El servidor se ejecuta localmente y no requiere acceso a red.</p>
    <pre><code>binoracle mcp</code></pre>
    <p>Añade a la configuración de tu cliente:</p>
    <pre><code>{{
  "mcpServers": {{
    "binoracle": {{
      "command": "binoracle",
      "args": ["mcp"]
    }}
  }}
}}</code></pre>
    <details>
      <summary>Ejemplo de herramientas MCP ({_mcp_tool_count or "~100"} en total, ver la referencia completa)</summary>
      <p style="margin-top:.75rem;line-height:2">
        <code>triage</code> <code>hunt</code> <code>primitives</code> <code>analyze_chains</code> <code>rop_arsenal</code> <code>autopwn</code> <code>decompile_native</code> <code>open_binary</code> <code>identify_artifact</code> <code>investigate_cve</code> <code>scan</code> <code>scan_iocs</code> <code>inspect_elf_layout</code> <code>inspect_pe</code> <code>inspect_apk</code> <code>inspect_macho</code> <code>inspect_dotnet_assembly</code> <code>inspect_wasm_artifact</code> <code>inspect_sqlite_database</code> <code>inspect_evm_bytecode</code> <code>autofuzz_afl</code> <code>dynamic_adb</code> <code>dynamic_frida</code> <code>dynamic_browser</code> <code>inspect_core_dump</code> <code>one_gadget</code> <code>cve_chain</code> <code>kernel_exploit_chain</code> <code>firmware_analyze</code> <code>kb_search</code> <code>finetune_dataset</code> <code>regression_diff</code>
        … y {max(_mcp_tool_count - 32, 0) if _mcp_tool_count else "más"} más que cubren Java/JAR, HAR, ASAR, plist, binarios Go/Rust, Flutter/Dart AOT, JS/Electron, grafos de llamadas, xrefs y el ledger de evidencia. Ver la <a href="mcp-tools-es.html">Referencia de herramientas MCP</a> para la tabla completa curada.
      </p>
    </details>

    <h2 id="referencia-comandos">Referencia CLI</h2>
    <table>
      <thead><tr><th>Comando</th><th>Descripción</th></tr></thead>
      <tbody>{cmd_trs}</tbody>
    </table>

    <h2 id="instalacion-paquete">Instalación</h2>
    <p>bin0racle todavía no está publicado en PyPI. Instálalo desde el código fuente:</p>
    <pre><code>git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt</code></pre>
    <p>Conjuntos de dependencias opcionales (declarados en <code>pyproject.toml</code>) instalan backends adicionales:</p>
    <pre><code>pip install -e ".[elf]"         # extras de pyelftools
pip install -e ".[pwn]"         # pwntools + capstone (búsqueda de gadgets ROP, desensamblado)
pip install -e ".[symbolic]"    # ejecución simbólica con angr
pip install -e ".[screenshots]" # Playwright para capturas en informes CVE
pip install -e ".[all]"         # todos los backends opcionales</code></pre>

    <table>
      <thead><tr><th></th><th>Mínimo</th><th>Recomendado</th></tr></thead>
      <tbody>
        <tr><td>Python</td><td>3.10</td><td>3.12</td></tr>
        <tr><td>RAM</td><td>8 GB</td><td>16 GB</td></tr>
        <tr><td>Docker</td><td>20.x</td><td>25.x</td></tr>
        <tr><td>Ollama</td><td>0.3</td><td>latest</td></tr>
        <tr><td>GPU</td><td>&mdash;</td><td>8 GB VRAM (Qwen 7B cuantizado)</td></tr>
      </tbody>
    </table>

    <h2 id="configuracion">Configuración</h2>
    <p>Toda la configuración se realiza mediante variables de entorno. No se requiere fichero de configuración.</p>
    <table>
      <thead><tr><th>Variable</th><th>Por defecto</th><th>Descripción</th></tr></thead>
      <tbody>
        <tr><td><code>BINORACLE_BACKEND</code></td><td><code>ollama</code></td><td>Backend LLM: <code>ollama</code> (por defecto) o <code>openai</code> para cualquier endpoint compatible con OpenAI (incl. la API compatible del propio Ollama)</td></tr>
        <tr><td><code>BINORACLE_BASE_URL</code></td><td><em>ninguno</em></td><td>URL base de la API LLM (p.ej. http://127.0.0.1:11434/v1)</td></tr>
        <tr><td><code>BINORACLE_MODEL</code></td><td><code>qwen2.5-coder:7b</code></td><td>Identificador del modelo</td></tr>
        <tr><td><code>BINORACLE_API_KEY</code></td><td><code>local</code></td><td>Clave API: el valor por defecto lo acepta Ollama; usa una clave real solo para backends en la nube</td></tr>
        <tr><td><code>BINORACLE_LANG</code></td><td><code>es</code></td><td>Idioma del informe: <code>es</code> o <code>en</code></td></tr>
      </tbody>
    </table>
    <pre><code># LLM local via Ollama (recomendado, completamente offline)
export BINORACLE_BACKEND=openai   # "openai" nombra el protocolo que habla Ollama en local, no el servicio de OpenAI
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b

# Backend en la nube compatible con OpenAI (opcional, NO el de Ollama de arriba)
export BINORACLE_BASE_URL=https://api.openai.com/v1
export BINORACLE_API_KEY=sk-...
export BINORACLE_MODEL=gpt-4o-mini

# Informes en inglés
export BINORACLE_LANG=en</code></pre>

    <h2 id="arquitectura">Arquitectura</h2>
    <img src="assets/architecture.svg" alt="Arquitectura de bin0racle" style="width:100%;border-radius:var(--r);border:1px solid var(--brd);margin:1rem 0;">

    <h2 id="corpus">Corpus de práctica</h2>
    <p>El repositorio incluye 40+ binarios vulnerables intencionalmente para practicar explotación local. Cada binario está compilado con una vulnerabilidad específica y un conjunto de mitigaciones para ejercitar una técnica concreta.</p>
    <pre><code># Compilar todas las muestras (requiere Docker o gcc)
samples/build.sh

# Ejecutar la cadena de exploit contra una muestra
binoracle autopwn samples/bin/ret2libc
binoracle autopwn samples/bin/fastbindup
binoracle autopwn samples/bin/hof
binoracle autopwn samples/bin/fmtstring
binoracle autopwn samples/bin/srop</code></pre>
    <p>Técnicas cubiertas: ret2win, ret2libc, SROP, tcache dup, fastbin dup, UAF, sobrescritura GOT por format string, fuga de canary, fuga de PIE, cadena CSU, DL-resolve, heap botcake, house-of-orange, unsafe-unlink, stack pivot, IO_FILE, callhijack, dlresolve32.</p>

    <h2 id="hoja-ruta">Hoja de ruta</h2>
    <p>Varias de estas capacidades (cadenas de exploit de kernel, análisis de firmware, cadenas multi-CVE, CVSS v4, puente Burp Suite MCP, decompilador JEB) ya están implementadas como comandos reales del CLI: ver la <a href="#referencia-comandos">Referencia CLI</a>. Para el estado detallado, versión planeada y esfuerzo estimado de cada elemento, consulta la <a href="roadmap-es.html">Hoja de ruta completa</a> (se genera directamente desde <code>ROADMAP.md</code>, la fuente real del proyecto).</p>

  </main>
</div>"""
    return shell("bin0racle: documentación en español", "docs", body, lang_other=("EN", "index.html"))

# ---------------------------------------------------------------------------
# Roadmap page
# ---------------------------------------------------------------------------
def roadmap_page():
    with open(os.path.join(ROOT, "ROADMAP.md"), encoding="utf-8") as f:
        raw = f.read()

    # Split by level-2 headings: ['intro', '## Head1', 'body1', '## Head2', 'body2', ...]
    chunks = re.split(r'^(## .+)$', raw, flags=re.MULTILINE)
    intro_raw = chunks[0]

    # Extract the two guiding principles from intro
    rules = re.findall(
        r'\d+\.\s+\*\*(.+?)\.\*\*\s+(.+?)(?=\n\d+\.|\n---|\Z)',
        intro_raw, re.DOTALL
    )
    principles_html = ''
    for rule_title, rule_body in rules[:2]:
        body_text = rule_body.strip().split('\n')[0].strip()
        if len(body_text) > 150:
            body_text = body_text[:150].rsplit(' ', 1)[0] + '…'
        principles_html += (
            f'<div class="rm-principle"><strong>{rule_title}.</strong> {body_text}</div>\n'
        )

    def eff_class(eff):
        e = eff.upper()
        if 'L' in e and 'M' not in e:
            return 'rm-eff-l'
        if 'M' in e:
            return 'rm-eff-m'
        return 'rm-eff-s'

    def render_section(heading_raw, content):
        heading = heading_raw[3:].strip()
        ver, title = (heading.split(' - ', 1) if ' - ' in heading else ('', heading))

        # First non-empty, non-bullet, non-heading paragraph
        desc = ''
        for para in re.split(r'\n\n+', content.strip()):
            p = para.strip()
            if p and not p.startswith('-') and not p.startswith('#'):
                desc = p.split('\n')[0].strip()
                break

        # Items: "- **[Effort] Name.**"
        items = re.findall(r'^- \*\*\[([^\]]+)\] (.+?)\.\*\*', content, re.MULTILINE)

        if not desc and not items:
            # Sections written as a running log of plain "- " prose bullets, with no lead
            # paragraph AND no "- **[Effort] Name.**" items either (e.g. "Cross-cutting
            # quality" and "Explicitly out of scope"), fall through both extractors above
            # empty -- so without this fallback the rendered card has no description and
            # no item grid, just an empty-looking header. Use the first bullet's own text
            # instead. Gated on `not items` too so this never fires for a v0.x section
            # whose body opens straight into its first "- **[Effort] Name.**" item (no
            # separate lead-in paragraph) -- those already have a real item grid; pulling
            # that same first bullet's full text into `desc` as well would just duplicate
            # it right above the grid.
            m = re.search(r'^- +(.+?)(?=\n- |\Z)', content.strip(), re.DOTALL)
            if m:
                desc = re.sub(r'\s+', ' ', m.group(1)).strip()
                desc = re.sub(r'~~(.+?)~~', r'\1', desc)
                desc = re.sub(r'\*\*(.+?)\*\*', r'\1', desc)
        if len(desc) > 220:
            desc = desc[:220].rsplit(' ', 1)[0] + '…'

        h_lower = heading.lower()
        if ver.startswith('v'):
            badge_type = 'version'
            badge_label = ver
        elif 'quality' in h_lower or 'ongoing' in h_lower:
            badge_type = 'ongoing'
            badge_label = 'ongoing'
        else:
            badge_type = 'scope'
            badge_label = 'out of scope'

        items_html = ''
        for effort, name in items:
            name_clean = re.sub(r'~~(.+?)~~', r'\1', name)
            ec = eff_class(effort)
            items_html += (
                f'<div class="rm-item">'
                f'<span class="rm-item-effort {ec}">{effort}</span>'
                f'<span class="rm-item-name">{name_clean}</span>'
                f'</div>\n'
            )

        desc_html   = f'<p class="rm-desc">{desc}</p>' if desc else ''
        items_grid  = f'<div class="rm-items">{items_html}</div>' if items_html else ''

        # Derive a stable anchor ID from the version/heading
        if ver.startswith('v'):
            card_id = ver.replace('.', '')
        elif 'cve verification' in h_lower:
            card_id = 'cve-engine-status'
        elif 'quality' in h_lower or 'ongoing' in h_lower:
            card_id = 'cross-cutting'
        else:
            card_id = 'out-of-scope'

        return f"""<div class="rm-card" id="{card_id}">
  <div class="rm-card-header">
    <span class="rm-badge {badge_type}">{badge_label}</span>
    <span class="rm-card-title">{title}</span>
  </div>
  <div class="rm-card-body">
    {desc_html}
    {items_grid}
  </div>
</div>
"""

    cards_html = ''
    for i in range(1, len(chunks), 2):
        if i + 1 < len(chunks):
            cards_html += render_section(chunks[i], chunks[i + 1])

    effort_legend = """
<div class="rm-effort-legend">
  <span><span class="rm-item-effort rm-eff-s">S</span> days</span>
  <span><span class="rm-item-effort rm-eff-m">M</span> week or two</span>
  <span><span class="rm-item-effort rm-eff-l">L</span> multi-week / research</span>
</div>"""

    body = f"""
<div class="doc-layout">
  {wiki_sidebar("roadmap", "en")}
  <main class="doc-content">
    <h1>Roadmap</h1>
    <p class="page-lead">Direction for versions after 0.1.0. Every item ships as a verified attack path, never a prompt.</p>

    <div class="rm-principles" style="margin:0 0 1.25rem;">
      {principles_html}
    </div>
    {effort_legend}
    <hr style="border:none;border-top:1px solid var(--brd);margin:1.5rem 0;">
    {cards_html}
  </main>
</div>"""
    return shell("Roadmap: bin0racle", "roadmap", body, lang_other=("ES", "roadmap-es.html"))


# ---------------------------------------------------------------------------
# Roadmap page (Spanish): hand-translated from ROADMAP.md's own section
# headings, lead paragraphs and [Effort] item names (the same condensed view
# roadmap_page() extracts from the file; this is not a live re-parse so it
# stays static, matching how every other hand-written ES page in this file
# works).
# ---------------------------------------------------------------------------
def roadmap_es_page():
    def eff_class(eff):
        e = eff.upper()
        if 'L' in e and 'M' not in e:
            return 'rm-eff-l'
        if 'M' in e:
            return 'rm-eff-m'
        return 'rm-eff-s'

    def card(card_id, badge_type, badge_label, title, desc, items):
        items_html = ''
        for effort, name in items:
            ec = eff_class(effort)
            items_html += (
                f'<div class="rm-item">'
                f'<span class="rm-item-effort {ec}">{effort}</span>'
                f'<span class="rm-item-name">{name}</span>'
                f'</div>\n'
            )
        desc_html = f'<p class="rm-desc">{desc}</p>' if desc else ''
        items_grid = f'<div class="rm-items">{items_html}</div>' if items_html else ''
        return f"""<div class="rm-card" id="{card_id}">
  <div class="rm-card-header">
    <span class="rm-badge {badge_type}">{badge_label}</span>
    <span class="rm-card-title">{title}</span>
  </div>
  <div class="rm-card-body">
    {desc_html}
    {items_grid}
  </div>
</div>
"""

    principles_html = (
        '<div class="rm-principle"><strong>Fundamentado sobre generado.</strong> '
        'La unidad de trabajo es una <em>ruta de ataque verificada</em>, nunca un prompt.</div>\n'
        '<div class="rm-principle"><strong>Sin falsos positivos por construcción.</strong> '
        'Las nuevas capacidades deben ser verificables por un oráculo, o se publican claramente '
        'etiquetadas como heurísticas/candidatas.</div>\n'
    )

    effort_legend = """
<div class="rm-effort-legend">
  <span><span class="rm-item-effort rm-eff-s">S</span> días</span>
  <span><span class="rm-item-effort rm-eff-m">M</span> una semana o dos</span>
  <span><span class="rm-item-effort rm-eff-l">L</span> multi-semana / investigación</span>
</div>"""

    cards_html = ''
    cards_html += card("v02", "version", "v0.2",
        "Primitivas de explotación más profundas",
        "Cerrar los puntos que salieron en 0.1.0 como \"ligeros\" (heap, ROP, infoleak, CFI).",
        [("L", "Motor de explotación de heap"),
         ("M", "ROP builder v2"),
         ("M", "Encadenado automático de infoleaks"),
         ("S-M", "Razonamiento CFI / SafeStack / ASan")])
    cards_html += card("v03", "version", "v0.3",
        "Exploits verificados, no solo alcanzabilidad verificada",
        "La dirección insignia: probar el impacto de extremo a extremo.",
        [("L", "Generación automática de PoC"),
         ("M", "Oráculo dinámico con Frida"),
         ("L", "Bucle concólico"),
         ("M", "Windows PE dinámico + simbólico")])
    cards_html += card("v04", "version", "v0.4",
        "Escala, formatos, n-day",
        "",
        [("M", "Patch-diff v2 (n-day)"),
         ("M", "Integración de fuzzing"),
         ("M", "Identificación de funciones en binarios sin símbolos"),
         ("S", "Más formatos y backends")])
    cards_html += card("v05", "version", "v0.5",
        "Producto, confianza, workflow",
        "",
        [("M", "Dashboard de regresión"),
         ("M", "Acción de CI"),
         ("L", "Base de conocimiento entre engagements"),
         ("M", "Calidad del modelo")])
    cards_html += card("cve-engine-status", "ongoing", "en curso",
        "Motor de verificación CVE (en curso)",
        "Rama separada de la hoja de ruta de explotación binaria de arriba: 48/107 CVEs "
        "verificados de extremo a extremo contra laboratorios Docker efímeros reales -- se "
        "exige evidencia dinámica dura, nunca una afirmación sin ella. Empezó siendo sobre "
        "todo plugins de WordPress; ahora también cubre Drupal, Ghost, Strapi, Directus, "
        "Craft CMS y objetivos Python/Node/Ruby con su propio Dockerfile/compose. La rama "
        "separada de corrupción de memoria/nativo (proyectos C/C++ reales compilados desde "
        "la fuente, nunca un paquete ni un harness sintético) lleva trece CVEs reales "
        "verificados de extremo a extremo en cuatro proyectos (siete de LibreDWG, dos de "
        "WebAssembly Binaryen, dos de FreeType, dos de OpenJPEG): dos (CVE-2026-9504 y "
        "CVE-2026-15182) solo confirmables gracias al nuevo fallback de build con "
        "AddressSanitizer, uno (CVE-2026-90622) el primero confirmado compilando el "
        "reproductor en C publicado por el investigador en vez de usar una herramienta CLI ya "
        "existente, CVE-2025-14957 y CVE-2026-8257 los primeros de un proyecto distinto de "
        "LibreDWG, CVE-2026-50811 el primero cuyo reporte original se presenta como fuga de "
        "información en vez de crash, CVE-2026-23865 el primero cuyo reportante adjuntó un "
        "paquete de reproducción completo y listo para ejecutar en vez de solo una "
        "descripción, CVE-2026-107080 el primer bug del lado del codificador (lo dispara la "
        "propia geometría de imagen/tile elegida por quien llama, sin ningún fichero "
        "malicioso de por medio) y el primero verificado contra un arreglo real que solo "
        "existe en el fork del reportante porque el PR en upstream aún no se mergea, y el "
        "último (CVE-2024-56827) el segundo de OpenJPEG, esta vez contra el arreglo real ya "
        "mergeado en upstream. También se verificó, con el mismo rigor, una vulnerabilidad "
        "real de FreeType ya corregida (issue #1459) que deliberadamente no se cuenta aquí "
        "por no tener CVE asignado.",
        [("S-M", "Barridos de falsos positivos con tolerancia cero (en curso)"),
         ("M", "Verificador de RCE de consola de depuración Werkzeug/Flask, arreglado de "
               "extremo a extremo"),
         ("M", "Más allá de WordPress")])
    cards_html += card("cross-cutting", "ongoing", "en curso",
        "Calidad transversal (en curso)",
        "Type hints + mypy, lint con ruff y una puerta de cobertura en CI. Primer "
        "incremento ya lanzado: la puerta de ruff es deliberadamente estrecha "
        "(solo pyflakes: imports sin usar, nombres no definidos, variables sin usar), "
        "confirmada en cero en todo el código base.",
        [])
    cards_html += card("out-of-scope", "scope", "fuera de alcance",
        "Explícitamente fuera de alcance",
        "Armamentización contra sistemas reales de terceros. Todo se mantiene para "
        "software autorizado, retos CTF, malware de laboratorio y engagements autorizados.",
        [])

    body = f"""
<div class="doc-layout">
  {wiki_sidebar("roadmap", "es")}
  <main class="doc-content">
    <h1>Hoja de ruta</h1>
    <p class="page-lead">Dirección para las versiones posteriores a la 0.1.0. Cada punto se publica como una ruta de ataque verificada, nunca como un prompt.</p>

    <div class="rm-principles" style="margin:0 0 1.25rem;">
      {principles_html}
    </div>
    {effort_legend}
    <hr style="border:none;border-top:1px solid var(--brd);margin:1.5rem 0;">
    {cards_html}
    <p style="margin-top:1.5rem;font-size:.85rem;color:var(--muted)">Esta página es un resumen traducido de <code>ROADMAP.md</code> en la raíz del repositorio; para el detalle técnico completo de cada punto (commits, archivos, casos límite verificados), consulta el archivo original en inglés.</p>
  </main>
</div>"""
    return shell("Hoja de Ruta: bin0racle", "roadmap", body, lang_other=("EN", "roadmap.html"))


# ---------------------------------------------------------------------------
# Tutorial page (English)
# ---------------------------------------------------------------------------
def tutorial_page():
    body = f"""
<div class="doc-layout">
  {wiki_sidebar("tutorial", "en")}
  <main class="doc-content">

    <h1 id="overview">bin0racle Tutorial</h1>
    <p>This tutorial walks through every capability bin0racle provides: from initial setup to running a full CVE investigation and generating an exploit chain against a local binary. All operations run entirely on your machine; no external API keys or cloud services are required.</p>

    <div class="doc-callout danger">
      <strong>Legal notice:</strong> bin0racle is a research and educational tool.
      All CVE labs run against Docker containers you provision locally.
      Do not use this tool against systems you do not own or lack explicit written authorization to test.
    </div>

    <h2 id="install">1. Installation</h2>
    <p>bin0racle requires Python 3.10 or later and Docker 20+. It is not yet published on PyPI. Install from source:</p>
    <pre><code>git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt</code></pre>
    <p>Install optional extras (declared in <code>pyproject.toml</code>) to unlock additional analysis backends:</p>
    <pre><code>pip install -e ".[pwn]"        # pwntools + capstone (ROP/gadget search, disassembly)
pip install -e ".[symbolic]"   # angr symbolic execution
pip install -e ".[screenshots]" # Playwright screenshots in CVE reports
pip install -e ".[all]"        # every optional backend</code></pre>

    <p>Verify the installation:</p>
    <pre><code>binoracle doctor</code></pre>

    <h2 id="configure">2. Configuration</h2>
    <p>bin0racle needs a local LLM to generate exploit hypotheses. The recommended setup is <strong>Qwen 2.5 Coder 7B</strong> running via <a href="https://ollama.com" target="_blank" rel="noopener">Ollama</a>.</p>

    <h3>Install Ollama and pull the model</h3>
    <pre><code># Linux / macOS
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5-coder:7b</code></pre>

    <h3>Set environment variables</h3>
    <pre><code>export BINORACLE_BACKEND=openai   # wire protocol name only -- points at Ollama below, not OpenAI's API
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b
export BINORACLE_LANG=en    # report language: en or es</code></pre>

    <p>Add these to your shell profile (<code>~/.bashrc</code>, <code>~/.zshrc</code>) to persist them across sessions. <code>BACKEND=openai</code> here just names the wire protocol Ollama speaks locally at <code>127.0.0.1:11434</code> -- nothing is sent to OpenAI's service, and no API key or internet connection is needed.</p>

    <h3>System requirements</h3>
    <table>
      <thead><tr><th>Dependency</th><th>Minimum</th><th>Recommended</th></tr></thead>
      <tbody>
        <tr><td>Python</td><td>3.10</td><td>3.12</td></tr>
        <tr><td>RAM</td><td>8 GB</td><td>16 GB</td></tr>
        <tr><td>Docker</td><td>20.x</td><td>25.x</td></tr>
        <tr><td>Ollama</td><td>0.3</td><td>latest</td></tr>
        <tr><td>GPU (optional)</td><td>N/A</td><td>8 GB VRAM (Qwen 7B quantized)</td></tr>
      </tbody>
    </table>

    <h2 id="cve">3. CVE Engine</h2>
    <p>The CVE engine takes a CVE identifier, retrieves the descriptor from NVD, feeds it to the local LLM, and autonomously generates and verifies an exploit proof-of-concept against an ephemeral Docker lab.</p>

    <h3>Basic usage</h3>
    <pre><code># Investigate a single CVE
binoracle cve CVE-2025-27516

# Batch, parallelized (3 at a time, 500 s budget per CVE)
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 CVE-2025-59681 --parallel 3 --budget 500 --chain

# Force English report
binoracle cve CVE-2025-27516 --lang en

# Write HTML report to file (with embedded Playwright screenshots)
binoracle cve CVE-2025-27516 --html ./reports/CVE-2025-27516.html</code></pre>

    <h3>What the engine does, step by step</h3>
    <table>
      <thead><tr><th>Step</th><th>What happens</th></tr></thead>
      <tbody>
        <tr><td><strong>1. NVD fetch</strong></td><td>Retrieves the CVE record: identifier, CVSS score, affected package version, and the plain-language description.</td></tr>
        <tr><td><strong>2. LLM hypothesis</strong></td><td>Qwen 2.5 Coder reads the description and outputs a structured hypothesis: vulnerability class (SSTI, SQLi, RCE…), affected endpoint, payload strategy, and the technology scaffolder to use.</td></tr>
        <tr><td><strong>3. Scaffolder selection</strong></td><td>The engine maps the detected ecosystem (Flask, Rails, Spring, WordPress…) to the matching Docker Compose lab template.</td></tr>
        <tr><td><strong>4. Docker lab</strong></td><td>An ephemeral lab is built and started with the vulnerable package pinned at the affected version. The lab is torn down when the run finishes.</td></tr>
        <tr><td><strong>5. Playwright verification</strong></td><td>The PoC is executed against the running lab. Playwright captures screenshots at each HTTP step, records request/response pairs, and writes the structured HTML report.</td></tr>
      </tbody>
    </table>

    <h3>Supported vulnerability classes</h3>
    <table>
      <thead><tr><th>Class</th><th>Scaffolders</th></tr></thead>
      <tbody>
        <tr><td>SSTI (Jinja2, Twig, Smarty)</td><td><code>pip</code> / <code>gem</code></td></tr>
        <tr><td>SQLi (GET / POST / JSON / header)</td><td><code>pip</code> / <code>gem</code> / <code>php</code> / <code>maven</code></td></tr>
        <tr><td>Path traversal / LFI</td><td><code>pip</code> / <code>gem</code> / <code>npm</code> / <code>httpd</code></td></tr>
        <tr><td>RCE / command injection</td><td><code>pip</code> / <code>gem</code> / <code>npm</code></td></tr>
        <tr><td>XSS (reflected / stored)</td><td><code>pip</code> / <code>npm</code></td></tr>
        <tr><td>SSRF</td><td><code>pip</code> / <code>npm</code></td></tr>
        <tr><td>XXE</td><td><code>java</code> / <code>maven</code></td></tr>
        <tr><td>Deserialization</td><td><code>java</code> / <code>gem (Marshal)</code></td></tr>
        <tr><td>Auth bypass / IDOR</td><td><code>pip</code> / <code>gem</code> / <code>npm</code></td></tr>
        <tr><td>File upload / webshell</td><td><code>pip</code></td></tr>
        <tr><td>CSRF</td><td><code>pip</code> / <code>gem</code></td></tr>
        <tr><td>WordPress plugins (any public slug)</td><td>WP Docker</td></tr>
        <tr><td>Joomla / Drupal extensions</td><td>CMS Docker</td></tr>
        <tr><td>Java / Maven (Spring, Struts, Log4j)</td><td><code>maven</code></td></tr>
        <tr><td>PHP Composer packages</td><td><code>php</code></td></tr>
        <tr><td>npm / Node.js / Next.js</td><td><code>npm</code></td></tr>
        <tr><td>Ruby gems (Rails, Rack, Sinatra)</td><td><code>gem</code></td></tr>
      </tbody>
    </table>

    <h2 id="binary">4. Binary RE Engine</h2>
    <p>The binary engine provides automated exploit generation, static analysis, decompilation, and ROP chain synthesis across a wide range of binary formats.</p>

    <h3>Automated exploit chain</h3>
    <pre><code># Full exploit chain: technique is auto-selected, verified by execution
binoracle autopwn ./binary

# Static analysis: mitigations, symbols, imports, sections
binoracle triage ./binary

# Multi-backend decompilation + LLM synthesis (as part of the full audit)
binoracle audit ./binary

# ROP gadget search and chain synthesis
binoracle rop ./binary

# Best-gadget-per-register ROP arsenal (syscall, pivot, ret2csu, one_gadget)
binoracle arsenal ./binary</code></pre>

    <h3>Exploit families</h3>
    <table>
      <thead><tr><th>Family</th><th>Techniques</th></tr></thead>
      <tbody>
        <tr><td><strong>Stack</strong></td><td>ret2win, ret2libc, ret2plt, ret2csu, SROP (x86-64/x86-32/aarch64), stack pivot, ROP chains</td></tr>
        <tr><td><strong>Heap</strong></td><td>tcache dup, fastbin dup, UAF, double-free, House-of-Force, House-of-Spirit, House-of-Orange, House-of-Mind, large-bin attack, unsafe-unlink, Botcake</td></tr>
        <tr><td><strong>Format string</strong></td><td>%n arbitrary write, GOT overwrite, canary leak, PIE leak</td></tr>
        <tr><td><strong>Low-level</strong></td><td>shellcode (NX off), bad-char scrubbing, IO_FILE exploit, DL-resolve, GOT hijack</td></tr>
        <tr><td><strong>Canary</strong></td><td>leak + reuse, fork brute-force</td></tr>
        <tr><td><strong>PIE</strong></td><td>partial overwrite, leak chain</td></tr>
      </tbody>
    </table>

    <h3>Working with the practice corpus</h3>
    <p>bin0racle ships 40+ intentionally vulnerable binaries for local practice.</p>
    <pre><code># Compile the corpus (requires Docker or gcc)
samples/build.sh

# Run triage on a classic ret2win binary
binoracle triage samples/bin/ret2win

# Generate a full exploit chain
binoracle autopwn samples/bin/ret2libc
binoracle autopwn samples/bin/fmtstring
binoracle autopwn samples/bin/fastbindup</code></pre>

    <p>Techniques covered: ret2win, ret2libc, SROP, tcache dup, fastbin dup, UAF, format string GOT overwrite, canary leak, PIE leak, CSU chain, DL-resolve, heap botcake, house-of-orange, unsafe-unlink, stack pivot, IO_FILE, callhijack, dlresolve32.</p>

    <h2 id="mcp">5. MCP Server</h2>
    <p>Start the MCP server to expose all bin0racle capabilities as ~100 tools to MCP-compatible clients such as Claude Desktop, Cursor, or Zed.</p>
    <pre><code>binoracle mcp</code></pre>

    <p>Add the server to your client configuration:</p>
    <pre><code>// claude_desktop_config.json
{{
  "mcpServers": {{
    "binoracle": {{
      "command": "binoracle",
      "args": ["mcp"]
    }}
  }}
}}</code></pre>

    <p>Key MCP tools: <code>triage</code>, <code>hunt</code>, <code>primitives</code>, <code>analyze_chains</code>, <code>rop_arsenal</code>, <code>autopwn</code>, <code>decompile_native</code>, <code>identify_artifact</code>, <code>investigate_cve</code>, <code>scan</code>, <code>scan_iocs</code>, <code>inspect_elf_layout</code>, <code>inspect_pe</code>, <code>inspect_apk</code>, <code>inspect_dotnet_assembly</code>, <code>inspect_wasm_artifact</code>, <code>inspect_sqlite_database</code>, <code>inspect_evm_bytecode</code>, <code>autofuzz_afl</code>, <code>dynamic_adb</code>, <code>cve_chain</code>, <code>kernel_exploit_chain</code>, <code>firmware_analyze</code>. See the <a href="mcp-tools.html">MCP Tools Reference</a> for the full table.</p>

    <h2 id="reports">6. Reports</h2>
    <p>Each CVE investigation produces a structured HTML report containing:</p>
    <ul>
      <li>Executive summary with CVSS score and severity classification</li>
      <li>LLM hypothesis with the full reasoning chain</li>
      <li>Lab scaffold configuration and Docker Compose specification</li>
      <li>Playwright screenshots at each verification step</li>
      <li>Complete PoC code (curl, Python, pwntools)</li>
      <li>Remediation recommendations with specific fix guidance</li>
    </ul>
    <pre><code># Write report to a specific HTML file
binoracle cve CVE-2025-27516 --html ./reports/my-research/CVE-2025-27516.html</code></pre>

    <h2 id="corpus">7. Practice Corpus</h2>
    <p>The practice corpus is a set of intentionally vulnerable binaries designed to cover every exploit technique bin0racle supports. Compile them with Docker or native gcc:</p>
    <pre><code># Build the corpus -- the script auto-detects Docker (prefers an already-pulled
# gcc:13 image) and falls back to the host gcc on Linux; it takes no flags.
samples/build.sh</code></pre>

    <p>After building, the binaries are in <code>samples/bin/</code>. Work through them in order of increasing difficulty:</p>
    <table>
      <thead><tr><th>Binary</th><th>Technique</th><th>Difficulty</th></tr></thead>
      <tbody>
        <tr><td><code>ret2win</code></td><td>Simple return address overwrite</td><td>Beginner</td></tr>
        <tr><td><code>ret2libc</code></td><td>Ret-to-libc with ROP stub</td><td>Beginner</td></tr>
        <tr><td><code>fmtstring</code></td><td>GOT overwrite via %n</td><td>Intermediate</td></tr>
        <tr><td><code>canleak</code></td><td>Stack canary leak + reuse</td><td>Intermediate</td></tr>
        <tr><td><code>fastbindup</code></td><td>fastbin/tcache double-free primitive</td><td>Intermediate</td></tr>
        <tr><td><code>hof</code></td><td>House-of-Force heap exploitation</td><td>Advanced</td></tr>
        <tr><td><code>srop</code></td><td>Sigreturn-oriented programming</td><td>Advanced</td></tr>
        <tr><td><code>iofile</code></td><td>IO_FILE structure hijack</td><td>Advanced</td></tr>
      </tbody>
    </table>

  </main>
</div>"""
    return shell("Tutorial: bin0racle", "tutorial", body, lang_other=("ES", "tutorial-es.html"))

# ---------------------------------------------------------------------------
# Tutorial page (Spanish)
# ---------------------------------------------------------------------------
def tutorial_es_page():
    body = f"""
<div class="doc-layout">
  {wiki_sidebar("tutorial", "es")}
  <main class="doc-content">

    <h1 id="descripcion">Tutorial de bin0racle</h1>
    <p>Este tutorial recorre todas las capacidades de bin0racle: desde la instalación inicial hasta ejecutar una investigación CVE completa y generar una cadena de exploit contra un binario local. Todo se ejecuta en tu máquina; no se requieren claves de API externas ni servicios en la nube.</p>

    <div class="doc-callout danger">
      <strong>Aviso legal:</strong> bin0racle es una herramienta de investigación y educación.
      Todos los laboratorios CVE se ejecutan contra contenedores Docker que tú creas localmente.
      No la uses contra sistemas que no sean tuyos o para los que no tengas permiso escrito explícito.
    </div>

    <h2 id="instalacion">1. Instalación</h2>
    <p>bin0racle requiere Python 3.10 o superior y Docker 20+. Aún no está publicado en PyPI. Instálalo desde el código fuente:</p>
    <pre><code>git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt</code></pre>
    <p>Instala extras opcionales (declarados en <code>pyproject.toml</code>) para desbloquear backends de análisis adicionales:</p>
    <pre><code>pip install -e ".[pwn]"        # pwntools + capstone (búsqueda de gadgets ROP, desensamblado)
pip install -e ".[symbolic]"   # ejecución simbólica angr
pip install -e ".[screenshots]" # capturas Playwright en informes CVE
pip install -e ".[all]"        # todos los backends opcionales</code></pre>
    <p>Verifica la instalación:</p>
    <pre><code>binoracle doctor</code></pre>

    <h2 id="configuracion">2. Configuración</h2>
    <p>bin0racle necesita un LLM local para generar hipótesis de exploit. La configuración recomendada es <strong>Qwen 2.5 Coder 7B</strong> ejecutándose mediante <a href="https://ollama.com" target="_blank" rel="noopener">Ollama</a>.</p>

    <h3>Instalar Ollama y descargar el modelo</h3>
    <pre><code># Linux / macOS
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5-coder:7b</code></pre>

    <h3>Variables de entorno</h3>
    <pre><code>export BINORACLE_BACKEND=openai   # solo el nombre del protocolo -- apunta a Ollama local, no a la API de OpenAI
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b
export BINORACLE_LANG=es    # idioma del informe: es o en</code></pre>

    <p>Añade estas líneas a tu perfil de shell (<code>~/.bashrc</code>, <code>~/.zshrc</code>) para que persistan entre sesiones. <code>BACKEND=openai</code> aqui solo nombra el protocolo que Ollama habla en local en <code>127.0.0.1:11434</code> -- no se envía nada a OpenAI, y no hace falta clave API ni conexión a internet.</p>

    <h3>Requisitos del sistema</h3>
    <table>
      <thead><tr><th>Dependencia</th><th>Mínimo</th><th>Recomendado</th></tr></thead>
      <tbody>
        <tr><td>Python</td><td>3.10</td><td>3.12</td></tr>
        <tr><td>RAM</td><td>8 GB</td><td>16 GB</td></tr>
        <tr><td>Docker</td><td>20.x</td><td>25.x</td></tr>
        <tr><td>Ollama</td><td>0.3</td><td>latest</td></tr>
        <tr><td>GPU (opcional)</td><td>N/A</td><td>8 GB VRAM (Qwen 7B cuantizado)</td></tr>
      </tbody>
    </table>

    <h2 id="motor-cve">3. Motor CVE</h2>
    <p>El motor CVE toma un identificador CVE, recupera el descriptor de NVD, lo envía al LLM local, y genera y verifica de forma autónoma un proof-of-concept de exploit contra un laboratorio Docker efímero.</p>

    <h3>Uso básico</h3>
    <pre><code># Investigar un CVE individual
binoracle cve CVE-2025-27516

# Lote, paralelizado (3 en paralelo, presupuesto 500 s por CVE)
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 CVE-2025-59681 --parallel 3 --budget 500 --chain

# Informe en inglés
binoracle cve CVE-2025-27516 --lang en

# Escribir informe HTML en fichero (con capturas Playwright embebidas)
binoracle cve CVE-2025-27516 --html ./informes/CVE-2025-27516.html</code></pre>

    <h3>Pasos del motor, en detalle</h3>
    <table>
      <thead><tr><th>Paso</th><th>Qué ocurre</th></tr></thead>
      <tbody>
        <tr><td><strong>1. Obtención NVD</strong></td><td>Recupera el registro CVE: identificador, puntuación CVSS, versión del paquete afectado y la descripción en lenguaje natural.</td></tr>
        <tr><td><strong>2. Hipótesis LLM</strong></td><td>Qwen 2.5 Coder lee la descripción y genera una hipótesis estructurada: clase de vulnerabilidad (SSTI, SQLi, RCE…), endpoint afectado, estrategia de payload y scaffolder tecnológico.</td></tr>
        <tr><td><strong>3. Selección del scaffolder</strong></td><td>El motor mapea el ecosistema detectado (Flask, Rails, Spring, WordPress…) a la plantilla Docker Compose correspondiente.</td></tr>
        <tr><td><strong>4. Laboratorio Docker</strong></td><td>Se construye y arranca un lab efímero con el paquete vulnerable fijado en la versión afectada. El lab se destruye al finalizar la ejecución.</td></tr>
        <tr><td><strong>5. Verificación Playwright</strong></td><td>El PoC se ejecuta contra el lab. Playwright captura pantallas en cada paso HTTP, registra los pares solicitud/respuesta y escribe el informe HTML estructurado.</td></tr>
      </tbody>
    </table>

    <h3>Clases de vulnerabilidad soportadas</h3>
    <table>
      <thead><tr><th>Clase</th><th>Scaffolders</th></tr></thead>
      <tbody>
        <tr><td>SSTI (Jinja2, Twig, Smarty)</td><td><code>pip</code> / <code>gem</code></td></tr>
        <tr><td>SQLi (GET / POST / JSON / header)</td><td><code>pip</code> / <code>gem</code> / <code>php</code> / <code>maven</code></td></tr>
        <tr><td>Path traversal / LFI</td><td><code>pip</code> / <code>gem</code> / <code>npm</code> / <code>httpd</code></td></tr>
        <tr><td>RCE / inyección de comandos</td><td><code>pip</code> / <code>gem</code> / <code>npm</code></td></tr>
        <tr><td>XSS (reflected / stored)</td><td><code>pip</code> / <code>npm</code></td></tr>
        <tr><td>SSRF</td><td><code>pip</code> / <code>npm</code></td></tr>
        <tr><td>XXE</td><td><code>java</code> / <code>maven</code></td></tr>
        <tr><td>Deserialización</td><td><code>java</code> / <code>gem (Marshal)</code></td></tr>
        <tr><td>Auth Bypass / IDOR</td><td><code>pip</code> / <code>gem</code> / <code>npm</code></td></tr>
        <tr><td>Subida de ficheros / Webshell</td><td><code>pip</code></td></tr>
        <tr><td>CSRF</td><td><code>pip</code> / <code>gem</code></td></tr>
        <tr><td>Plugins WordPress (100+)</td><td>WP Docker</td></tr>
        <tr><td>Extensiones Joomla / Drupal</td><td>CMS Docker</td></tr>
        <tr><td>Java / Maven (Spring, Struts, Log4j)</td><td><code>maven</code></td></tr>
        <tr><td>Paquetes PHP Composer</td><td><code>php</code></td></tr>
        <tr><td>npm / Node.js / Next.js</td><td><code>npm</code></td></tr>
        <tr><td>Gems Ruby (Rails, Rack, Sinatra)</td><td><code>gem</code></td></tr>
      </tbody>
    </table>

    <h2 id="binario">4. Motor de Reversing Binario</h2>
    <p>El motor binario proporciona generación de exploits automatizada, análisis estático, decompilación y síntesis de cadenas ROP para una amplia variedad de formatos binarios.</p>

    <h3>Uso básico</h3>
    <pre><code># Cadena de exploit completa: técnica seleccionada y verificada por ejecución
binoracle autopwn ./binario

# Análisis estático: mitigaciones, símbolos, importaciones, secciones
binoracle triage ./binario

# Decompilación multi-motor + síntesis LLM (dentro de la auditoría completa)
binoracle audit ./binario

# Búsqueda de gadgets ROP y síntesis de cadena
binoracle rop ./binario

# Mejor gadget ROP por registro (syscall, pivot, ret2csu, one_gadget)
binoracle arsenal ./binario</code></pre>

    <h3>Familias de exploit</h3>
    <table>
      <thead><tr><th>Familia</th><th>Técnicas</th></tr></thead>
      <tbody>
        <tr><td><strong>Stack</strong></td><td>ret2win, ret2libc, ret2plt, ret2csu, SROP (x86-64/x86-32/aarch64), stack pivot, cadenas ROP</td></tr>
        <tr><td><strong>Heap</strong></td><td>tcache dup, fastbin dup, UAF, double-free, House-of-Force/Spirit/Orange/Mind, large-bin attack, unsafe-unlink, Botcake</td></tr>
        <tr><td><strong>Format String</strong></td><td>escritura arbitraria con %n, sobrescritura GOT, fuga de canary, fuga de PIE</td></tr>
        <tr><td><strong>Bajo nivel</strong></td><td>shellcode (NX off), limpieza de bad-chars, exploit IO_FILE, DL-resolve, secuestro GOT</td></tr>
        <tr><td><strong>Canary</strong></td><td>fuga + reutilización, fuerza bruta en fork</td></tr>
        <tr><td><strong>PIE</strong></td><td>sobrescritura parcial, cadena de fugas</td></tr>
      </tbody>
    </table>

    <h3>Corpus de práctica</h3>
    <p>bin0racle incluye 40+ binarios intencionalmente vulnerables para práctica local.</p>
    <pre><code># Compilar el corpus (requiere Docker o gcc)
samples/build.sh

# Análisis del binario más sencillo
binoracle triage samples/bin/ret2win

# Generar cadena de exploit
binoracle autopwn samples/bin/ret2libc
binoracle autopwn samples/bin/fmtstring
binoracle autopwn samples/bin/fastbindup</code></pre>

    <p>Técnicas cubiertas: ret2win, ret2libc, SROP, tcache dup, fastbin dup, UAF, format string GOT overwrite, canary leak, PIE leak, CSU chain, DL-resolve, heap botcake, house-of-orange, unsafe-unlink, stack pivot, IO_FILE, callhijack, dlresolve32.</p>

    <h2 id="mcp">5. Servidor MCP</h2>
    <p>Inicia el servidor MCP para exponer todas las capacidades de bin0racle como ~100 herramientas a clientes compatibles con MCP como Claude Desktop, Cursor o Zed.</p>
    <pre><code>binoracle mcp</code></pre>
    <pre><code>// claude_desktop_config.json
{{
  "mcpServers": {{
    "binoracle": {{
      "command": "binoracle",
      "args": ["mcp"]
    }}
  }}
}}</code></pre>

    <p>Herramientas MCP clave: <code>triage</code>, <code>hunt</code>, <code>primitives</code>, <code>analyze_chains</code>, <code>rop_arsenal</code>, <code>autopwn</code>, <code>decompile_native</code>, <code>identify_artifact</code>, <code>investigate_cve</code>, <code>scan</code>, <code>scan_iocs</code>, <code>inspect_elf_layout</code>, <code>inspect_pe</code>, <code>inspect_apk</code>, <code>inspect_dotnet_assembly</code>, <code>inspect_wasm_artifact</code>, <code>inspect_sqlite_database</code>, <code>inspect_evm_bytecode</code>, <code>autofuzz_afl</code>, <code>dynamic_adb</code>, <code>cve_chain</code>, <code>kernel_exploit_chain</code>, <code>firmware_analyze</code>. Ver la <a href="mcp-tools-es.html">Referencia de herramientas MCP</a> para la tabla completa.</p>

    <h2 id="informes">6. Informes</h2>
    <p>Cada investigación CVE genera un informe HTML con:</p>
    <ul>
      <li>Resumen ejecutivo con puntuación CVSS y clasificación de severidad</li>
      <li>Hipótesis del LLM con la cadena de razonamiento completa</li>
      <li>Configuración del laboratorio y especificación Docker Compose</li>
      <li>Capturas de pantalla de Playwright en cada paso de verificación</li>
      <li>Código PoC completo (curl, Python, pwntools)</li>
      <li>Recomendaciones de remediación con orientación específica</li>
    </ul>
    <pre><code># Escribir el informe en un fichero HTML específico
binoracle cve CVE-2025-27516 --html ./informes/mi-investigacion/CVE-2025-27516.html</code></pre>

    <h2 id="corpus">7. Corpus de práctica</h2>
    <p>El corpus de práctica es un conjunto de binarios intencionalmente vulnerables diseñado para cubrir todas las técnicas de exploit que soporta bin0racle. Compílalos con Docker o gcc nativo:</p>
    <pre><code># Compilar el corpus -- el script detecta Docker automáticamente (prefiere una
# imagen gcc:13 ya descargada) y usa el gcc del host en Linux si no está disponible;
# no necesita flags.
samples/build.sh</code></pre>

    <p>Tras compilar, los binarios están en <code>samples/bin/</code>. Trabaja con ellos en orden de dificultad creciente:</p>
    <table>
      <thead><tr><th>Binario</th><th>Técnica</th><th>Dificultad</th></tr></thead>
      <tbody>
        <tr><td><code>ret2win</code></td><td>Sobrescritura de dirección de retorno</td><td>Principiante</td></tr>
        <tr><td><code>ret2libc</code></td><td>Ret-to-libc con stub ROP</td><td>Principiante</td></tr>
        <tr><td><code>fmtstring</code></td><td>Sobrescritura GOT con %n</td><td>Intermedio</td></tr>
        <tr><td><code>canleak</code></td><td>Fuga de canary de pila + reutilización</td><td>Intermedio</td></tr>
        <tr><td><code>fastbindup</code></td><td>Primitiva double-free fastbin/tcache</td><td>Intermedio</td></tr>
        <tr><td><code>hof</code></td><td>Explotación heap House-of-Force</td><td>Avanzado</td></tr>
        <tr><td><code>srop</code></td><td>Programación orientada a Sigreturn</td><td>Avanzado</td></tr>
        <tr><td><code>iofile</code></td><td>Secuestro de estructura IO_FILE</td><td>Avanzado</td></tr>
      </tbody>
    </table>

  </main>
</div>"""
    return shell("Tutorial de bin0racle", "tutorial", body, lang_other=("EN", "tutorial.html"))

# ---------------------------------------------------------------------------
# Architecture page
# ---------------------------------------------------------------------------
def architecture_page():
    arch_svg = """<svg viewBox="0 0 900 500" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-height:500px;font-family:system-ui,sans-serif">
  <defs>
    <marker id="arr" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
      <path d="M0,0 L0,6 L8,3 z" fill="#58a6ff"/>
    </marker>
  </defs>
  <rect x="10" y="10" width="880" height="480" rx="12" fill="#161b22" stroke="#30363d"/>
  <!-- Row 1: CLI -> Orchestrator (default pipeline) -> CVE Agent -> Workflows -> MCP -->
  <rect x="30" y="34" width="110" height="60" rx="8" fill="#1f6feb" stroke="#58a6ff"/>
  <text x="85" y="59" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">CLI</text>
  <text x="85" y="77" text-anchor="middle" fill="#b3d4ff" font-size="9.5">binoracle/cli.py</text>
  <rect x="170" y="34" width="170" height="60" rx="8" fill="#0d2847" stroke="#3fb950"/>
  <text x="255" y="55" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="700">Orchestrator</text>
  <text x="255" y="70" text-anchor="middle" fill="#8b949e" font-size="9.5">auto_chain.py: run_full_chain()</text>
  <text x="255" y="83" text-anchor="middle" fill="#8b949e" font-size="9.5">8-stage default pipeline</text>
  <rect x="370" y="34" width="140" height="60" rx="8" fill="#0d2847" stroke="#58a6ff"/>
  <text x="440" y="59" text-anchor="middle" fill="#58a6ff" font-size="13" font-weight="700">CVE Agent</text>
  <text x="440" y="77" text-anchor="middle" fill="#8b949e" font-size="9.5">workflows/cve_agent.py</text>
  <rect x="540" y="34" width="140" height="60" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="610" y="59" text-anchor="middle" fill="#bc8cff" font-size="13" font-weight="700">Workflows</text>
  <text x="610" y="77" text-anchor="middle" fill="#8b949e" font-size="9.5">workflows/*.py</text>
  <rect x="710" y="34" width="140" height="60" rx="8" fill="#0d2847" stroke="#3fb950"/>
  <text x="780" y="59" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="700">MCP Server</text>
  <text x="780" y="77" text-anchor="middle" fill="#8b949e" font-size="9.5">mcp_server.py</text>
  <!-- Row 2 -->
  <rect x="30" y="170" width="140" height="60" rx="8" fill="#0d2847" stroke="#d29922"/>
  <text x="100" y="195" text-anchor="middle" fill="#d29922" font-size="13" font-weight="700">Oracles</text>
  <text x="100" y="213" text-anchor="middle" fill="#8b949e" font-size="9.5">oracles/*.py</text>
  <rect x="220" y="170" width="150" height="60" rx="8" fill="#0d2847" stroke="#f85149"/>
  <text x="295" y="195" text-anchor="middle" fill="#f85149" font-size="13" font-weight="700">Report / HTML</text>
  <text x="295" y="213" text-anchor="middle" fill="#8b949e" font-size="9.5">report/html.py</text>
  <rect x="420" y="170" width="150" height="60" rx="8" fill="#0d2847" stroke="#58a6ff"/>
  <text x="495" y="195" text-anchor="middle" fill="#58a6ff" font-size="13" font-weight="700">Session Store</text>
  <text x="495" y="213" text-anchor="middle" fill="#8b949e" font-size="9.5">store/session.py</text>
  <rect x="620" y="170" width="150" height="60" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="695" y="195" text-anchor="middle" fill="#bc8cff" font-size="13" font-weight="700">RAG / KB</text>
  <text x="695" y="213" text-anchor="middle" fill="#8b949e" font-size="9.5">rag.py + kb/*.md</text>
  <!-- Row 3 / 4 -->
  <rect x="260" y="320" width="400" height="60" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="460" y="345" text-anchor="middle" fill="#8b949e" font-size="13" font-weight="700">LLM Backend</text>
  <text x="460" y="363" text-anchor="middle" fill="#8b949e" font-size="9.5">local Qwen via Ollama (OpenAI-compatible endpoint)</text>
  <rect x="260" y="410" width="400" height="60" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="460" y="435" text-anchor="middle" fill="#8b949e" font-size="13" font-weight="700">Docker Sandbox</text>
  <text x="460" y="453" text-anchor="middle" fill="#8b949e" font-size="9.5">wpverify · drupalverify · genericverify · autopoc</text>
  <!-- Arrows: row 1 chain -->
  <line x1="140" y1="64" x2="168" y2="64" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arr)"/>
  <line x1="340" y1="64" x2="368" y2="64" stroke="#3fb950" stroke-width="1.5" marker-end="url(#arr)"/>
  <line x1="510" y1="64" x2="538" y2="64" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arr)"/>
  <line x1="680" y1="64" x2="708" y2="64" stroke="#3fb950" stroke-width="1.5" marker-end="url(#arr)"/>
  <!-- CLI -> CVE Agent direct fallback (--no-chain), routed above the row -->
  <path d="M85,32 L85,20 L440,20 L440,32" fill="none" stroke="#8b949e" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#arr)"/>
  <text x="262" y="16" text-anchor="middle" fill="#8b949e" font-size="9">--no-chain fallback</text>
  <!-- row1 -> row2 -->
  <line x1="440" y1="94" x2="130" y2="168" stroke="#d29922" stroke-width="1.5" marker-end="url(#arr)"/>
  <line x1="420" y1="94" x2="310" y2="168" stroke="#f85149" stroke-width="1.5" marker-end="url(#arr)"/>
  <line x1="460" y1="94" x2="480" y2="168" stroke="#58a6ff" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#arr)"/>
  <line x1="630" y1="94" x2="680" y2="168" stroke="#bc8cff" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#arr)"/>
  <!-- row2 -> row3/4 -->
  <line x1="440" y1="230" x2="440" y2="318" stroke="#30363d" stroke-width="1.5" marker-end="url(#arr)"/>
  <line x1="610" y1="230" x2="500" y2="318" stroke="#30363d" stroke-width="1.5" marker-end="url(#arr)"/>
  <line x1="610" y1="230" x2="500" y2="408" stroke="#30363d" stroke-width="1.5" stroke-dasharray="5,2" marker-end="url(#arr)"/>
</svg>"""

    body = f"""
<div class="doc-layout">
{wiki_sidebar("architecture", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Architecture</h1>
  <p class="page-lead">bin0racle is built as a layered, modular Python package. Each layer has a single responsibility: the CLI wires them together, but every component can be imported and used independently.</p>

  <div style="margin:1.5rem 0;border:1px solid var(--brd);border-radius:var(--r);overflow:hidden;padding:1.5rem;background:var(--surf)">
    {arch_svg}
  </div>
  <p style="font-size:.82rem;color:var(--muted);text-align:center;margin-top:.25rem">Figure 1. Component map. Solid arrows = primary data paths. Dashed arrows = optional/lazy paths.</p>

  <h2 id="components">Components at a glance</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>Component</th><th>File / Package</th><th>Responsibility</th></tr></thead>
    <tbody>
      <tr><td><code>cli.py</code></td><td>binoracle/cli.py</td><td>Argument parsing, command dispatch, terminal output formatting</td></tr>
      <tr><td>CVE Agent</td><td>workflows/cve_agent.py</td><td>End-to-end CVE investigation: NVD lookup → LLM hypothesis → Docker lab → verification</td></tr>
      <tr><td>Workflows</td><td>workflows/*.py</td><td>Binary RE workflows: autopwn, cveplan, wpverify, drupalverify, firmware, kernel, finetune…</td></tr>
      <tr><td>Oracles</td><td>oracles/*.py</td><td>Grounded data extraction: radare2 (<code>static_r2.py</code>), angr (<code>symbolic_angr.py</code>), capstone fallback, ELF/PE metadata (<code>elf_meta.py</code>, <code>pe_meta.py</code>), dynamic debugger/Frida</td></tr>
      <tr><td>Report</td><td>report/html.py</td><td>Self-contained HTML report generation (CVE, binary, dataset)</td></tr>
      <tr><td>Session Store</td><td>store/session.py</td><td>SQLite-backed per-binary store for grounded facts and verified <code>Finding</code>s, so re-running on the same target is incremental</td></tr>
      <tr><td>RAG / KB</td><td>rag.py + kb/</td><td>Retrieval-augmented generation: searches the markdown knowledge base for technique context</td></tr>
      <tr><td>MCP Server</td><td>mcp_server.py</td><td>Exposes every tool as an MCP endpoint for Claude Desktop / VS Code / Zed</td></tr>
    </tbody>
  </table></div>

  <h2 id="diagram">Architecture Diagram</h2>
  <p>The diagram above shows two main pipelines flowing through the architecture:</p>
  <ol>
    <li><strong>CVE Pipeline:</strong> CLI → CVE Agent → Oracles + LLM + Docker → Report + Store</li>
    <li><strong>Binary RE Pipeline:</strong> CLI → Workflows → Oracles + LLM → Findings → Report</li>
  </ol>
  <p>Both pipelines share the same LLM backend, session store, RAG corpus, and HTML report generator. The MCP server wraps every tool and exposes it to AI assistants like Claude.</p>

  <h2 id="data-flow">Data Flow</h2>
  <p>When you run <code>binoracle cve CVE-2024-1234 -o report.html</code>, the following happens:</p>
  <ol>
    <li><strong>cli.py</strong> parses the command and calls <code>cmd_cve(args, config)</code>.</li>
    <li>By default, <code>cmd_cve</code> calls <code>run_full_chain()</code> in <strong>workflows/auto_chain.py</strong> &mdash; the same autonomous pipeline documented on the <a href="cve-chains.html">CVE Chains</a> page. It runs as a numbered 8-stage sequence (with several conditional sub-stages): <strong>1. Intelligence</strong> (NVD lookup: CVSS, severity, vector, description), <strong>2. LLM Hypothesis</strong> (target, trigger input, vulnerability class, attack plan &mdash; refined by correlating with adjacent/similar previously-verified CVEs and by extracting endpoints straight out of the NVD description), <strong>3. Classify</strong> (assigns an ecosystem/vuln class used to route the next stage), <strong>4. Patch diff</strong> (when a patch commit is known, diffs vulnerable vs. patched source to seed real PoC data; when no public PoC exists, the no-PoC hypothesis builder is grounded directly in that diff's real text instead of NVD prose alone, so the endpoint/parameter it guesses comes from the actual changed code rather than a paraphrase of it), <strong>5. Core investigation</strong> (scaffolds the Docker lab for the target ecosystem and runs the PoC, with automatic LLM re-hypothesis, a differential vuln-vs-patched test, and parameter fuzzing as fallbacks on failure, plus a post-verify impact-escalation pass once confirmed), <strong>6. Enrich</strong> (OSV/Nuclei/PoC-in-GitHub intel), <strong>7. Report</strong>, and <strong>8. Done</strong> (records the outcome, scores engine confidence, fires any configured notifications).</li>
    <li>Pass <code>--no-chain</code> to skip all of that and fall back to the older single-pass pipeline: <code>investigate_cve()</code> in <strong>cve_agent.py</strong> fetches the CVE from NVD, queries the LLM for a hypothesis, fetches a public PoC if one exists, statically grounds it in the real downloaded source, and scaffolds+runs one Docker lab &mdash; without the chain's correlation, differential-test, fuzzing or enrichment stages. This is also the default pipeline for <code>investigate-batch</code> and <code>investigate-watch</code> (they take an explicit <code>--chain</code> flag to opt into <code>run_full_chain()</code> instead).</li>
    <li>Either way, the result's evidence lives in an <code>Investigation</code> (single-pass) or <code>ChainResult</code> (chain) object, cached to disk under <code>~/.cache/binoracle/investigations/</code>.</li>
    <li><code>render_investigation()</code> (in cve_agent.py) renders the markdown report. <code>render_investigation_page()</code> (in <strong>report/html.py</strong>) wraps it in the professional HTML template.</li>
    <li>The HTML is written to the path you passed with <code>-o</code>. The terminal shows only the verdict box and the saved-path confirmation.</li>
  </ol>

  <h2 id="cli-layer">CLI Layer</h2>
  <p><code>binoracle/cli.py</code> is the single entry point. It defines subcommands using <code>argparse</code> subparsers:</p>
  <pre><code>binoracle investigate &lt;CVE-ID&gt; [--binary elf] [-o report.html] [--json evidence.json]
binoracle investigate-batch &lt;CVE-ID&gt; [&lt;CVE-ID&gt; ...] [--parallel 2]
binoracle cve-chain &lt;CVE-ID&gt; [&lt;CVE-ID&gt; ...] [--out dir]
binoracle view &lt;binary&gt;
binoracle analyze &lt;file&gt;
binoracle triage &lt;binary&gt;
binoracle hunt &lt;binary&gt;
binoracle firmware &lt;image&gt; [--out dir]
binoracle kernel-exploit [&lt;CVE-ID&gt;] [--primitive ret2usr|uaf_driver|...]
binoracle finetune [--reports-dir dir] [--model id] [--out dir]
binoracle mcp</code></pre>
  <p>Each subcommand handler (<code>cmd_investigate</code>, <code>cmd_firmware</code>, …) is a plain function that takes <code>(args, config)</code> and returns nothing. The exit code is set by <code>sys.exit()</code> only on explicit errors.</p>
  <p>The <code>config</code> object is built from environment variables and <code>~/.config/binoracle/config.toml</code>. No config file is required: sensible defaults apply for everything except the LLM backend URL.</p>

  <h2 id="agent-layer">Agent Layer</h2>
  <p><code>workflows/cve_agent.py</code> is by far the largest file in the project (~24,000 lines). It contains:</p>
  <ul>
    <li>The <code>Investigation</code> dataclass: the central data model for a CVE investigation.</li>
    <li><code>investigate_cve()</code>: the main orchestrator for the single-pass pipeline (see <a href="#data-flow">Data Flow</a>). It is a plain function, not a class. All state lives in the <code>Investigation</code> object passed by reference through helpers.</li>
    <li>No single clean public function per step: most of the real work lives in <code>_</code>-prefixed private helpers, one set per ecosystem &mdash; e.g. <code>_scaffold_pip_lab()</code>, <code>_scaffold_npm_lab()</code>, <code>_scaffold_maven_lab()</code>, <code>_scaffold_gem_lab()</code>, <code>_scaffold_go_lab()</code>, <code>_scaffold_rust_lab()</code>, <code>_scaffold_dotnet_lab()</code>, <code>_scaffold_php_lab()</code>, <code>_scaffold_httpd_lab()</code> for the Docker-lab stage. <code>fetch_public_poc_source()</code> fetches a public PoC and <code>_attach_grounded_source_snippets()</code> does the source-grounding pass. <code>render_investigation()</code> is the one clean public entry point left, for rendering the final markdown report.</li>
    <li>The investigation cache (read/write JSON to <code>~/.cache/binoracle/investigations/</code>).</li>
  </ul>
  <p>The agent never calls the CLI or the MCP server. It only knows about the <code>Investigation</code> dataclass and the step functions. This keeps it testable in isolation.</p>

  <h2 id="llm-escalation">Model Escalation (Stage 5b)</h2>
  <p>Stage 5's automatic LLM re-hypothesis (Stage 5b, the retry that fires when Stage 5's first attempt did not verify &mdash; see <a href="#data-flow">Data Flow</a>) can escalate that one retry call to a bigger/slower model when <code>BINORACLE_ESCALATION_MODEL</code> is configured. <code>make_escalation_backend()</code> (<strong>llm/__init__.py</strong>) mirrors the existing <code>make_fast_backend()</code> in the opposite direction: instead of trading reasoning quality for speed on cheap, frequently-called tasks, it trades speed for reasoning quality on one expensive call that only runs after Stage 5 has already failed &mdash; where the extra wait is already being paid for by the retry regardless of which model does it. Unset by default, so nothing changes unless explicitly configured.</p>
  <p>The decision to escalate is automatic and signal-driven, not a blanket model swap, based on two things computed in <strong>workflows/auto_chain.py</strong>:</p>
  <ul>
    <li><code>_extract_failure_context()</code>'s <code>failure_reason</code> category. Escalation only fires for <code>wrong_body</code>/<code>unknown</code> &mdash; the request reached real code and answered normally, but nothing in the response confirmed the hypothesis, which points at the hypothesis itself (endpoint/param/payload) rather than infrastructure. It never fires for <code>403</code>/<code>404</code>/<code>timeout</code>/<code>container_crash</code>/<code>server_error</code>: a smarter model facing the same unreachable target fails the same way, so escalating there would just add latency for nothing.</li>
    <li>The real pre-attempt-validation confidence, now actually threaded through instead of discarded. <code>cve_agent.py</code>'s own fast-model sanity check of the original hypothesis (<code>_pre_attempt_validate()</code>) used to compute this score and throw it away before Stage 5 ever ran; it is now stored in <code>result.evidence["pre_validate_confidence"]</code> and read back by Stage 5b. A confidence below <code>0.4</code> escalates regardless of the failure category above &mdash; direct first-party evidence the hypothesis was already shaky, independent of which HTTP symptom it eventually produced.</li>
  </ul>
  <p>This was validated live by comparing <code>qwen2.5-coder:7b</code> against <code>qwen2.5-coder:14b</code> on identical CVEs: on <em>CVE-2024-1561</em> the 7b model misread the vulnerability class as SQLi where the 14b model correctly identified a file-read; on <em>CVE-2025-55182</em> the 7b hypothesis was unusably vague while the 14b model correctly read RCE and spotted the real <code>Next-Action</code> header from the PoC. Both are exactly the <code>wrong_body</code>/low-confidence case this logic escalates &mdash; and exactly why the bigger model is reserved for it instead of running on every call, where most failures are budget/infrastructure and a bigger model only makes the timeout worse.</p>

  <h2 id="oracle-layer">Oracle Layer</h2>
  <p>Oracles are thin wrappers around external tools that return structured data:</p>
  <ul>
    <li><code>oracles/r2session.py</code>: manages r2pipe sessions against a binary, running radare2 commands and caching results for the binary's lifetime.</li>
    <li><code>oracles/static_r2.py</code> (<code>R2Oracle</code>): checksec via radare2 (<code>r2_checksec</code>: NX, PIE/PIC, canary), symbols, disassembly, and heuristic bypass hints.</li>
    <li><code>oracles/symbolic_angr.py</code> (<code>AngrOracle</code>): symbolic execution with angr. Used to prove reachability and compute exact stack-overflow offsets.</li>
    <li><code>oracles/capstone_fallback.py</code>: disassembly fallback when r2 is not installed.</li>
    <li><code>oracles/pe_meta.py</code>: PE header analysis (architecture, NX/ASLR flags via <code>DllCharacteristics</code>, sections).</li>
    <li><code>oracles/elf_meta.py</code> (<code>ElfMetaOracle</code>): ELF analysis (headers, sections, symbols).</li>
  </ul>
  <p>All oracles are <em>lazily imported</em>: they only load when the tool they wrap is actually available. Missing an oracle never crashes bin0racle; it degrades gracefully to what is installed.</p>

  <h2 id="web-verify">Generic Web Vulnerability Verification</h2>
  <p>CMS-specific CVEs (WordPress, Drupal, Joomla, ...) are verified by a matching module that knows the target's login flow and database schema (<code>wpverify.py</code> and siblings). For everything else &mdash; a CVE in an arbitrary package that ships its own Dockerfile/compose file &mdash; <code>workflows/genericverify.py</code> (~16,600 lines) provides one <code>verify_generic_*</code> function per vulnerability class. Each one spins up the target's real container via <code>_bootstrap_generic_lab()</code> and attacks it over HTTP; what differs per class is <strong>what counts as proof</strong>, because none of them can assume a stack (Python/Node/Go/PHP/Java/Ruby all behave differently once you're past "send an HTTP request"). The table below is grounded directly in each function's own docstring and logic &mdash; the italicized CVE IDs are ones its docstring names as the concrete case that motivated or validated the mechanism.</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Class</th><th>Mechanism &amp; what counts as proof</th></tr></thead>
    <tbody>
      <tr><td><code>verify_generic_command_injection</code></td><td>Plants a canary file inside the real container via <code>docker exec</code> after the HTTP request &mdash; every language writes to disk the same way, so this one check works regardless of stack. Optional <code>auth_required</code> drives an automatic login attempt (bearer token or session cookie) first.</td></tr>
      <tr><td><code>verify_generic_path_traversal</code></td><td>Same canary-file idea, varying <code>../</code> depth/encoding. Before trusting the LLM-suggested endpoint, it scans the source tree for real routes (Rack::Static, Sinatra, Flask) &mdash; needed for <em>CVE-2025-27610</em> (Rack::Static), where the vulnerable <code>/static/</code> path never appears in the NVD description and the LLM guesses <code>/cgi-bin/</code> instead. <code>query_suffix</code> exists specifically for <em>CVE-2025-30208</em> (Vite): appending <code>?import&amp;</code> bypasses its <code>@fs</code> allow-list.</td></tr>
      <tr><td><code>verify_generic_lfi_rce</code></td><td>A distinct, stronger class than path traversal: confirms LFI escalated to <strong>execution</strong> via access-log poisoning (the server logs the unsanitized <code>User-Agent</code> of every request; a vulnerable <code>include()</code>/<code>require()</code> on the log file runs it as code). Proof requires the injected code's <em>output</em> appearing in the response &mdash; the payload merely being reflected would only prove the file was read, not executed as code.</td></tr>
      <tr><td><code>verify_generic_idor</code></td><td>Deliberately weaker than the CMS-specific IDOR verifiers: with no generic login flow for an arbitrary stack, it can only show that two different IDs, requested without a session, return genuinely different content (not an identical generic 403/404 for both) &mdash; not that a real unprivileged user reached another user's resource. It sets <code>res.ok</code>, never <code>res.verified</code>, specifically so a report can't conflate this weaker signal with a true two-account takeover.</td></tr>
      <tr><td><code>verify_generic_file_upload</code></td><td>Uploads a benign double-extension file (e.g. <code>poc.php.jpg</code>) whose content just prints a random secret, then greps for that exact secret <em>inside the container</em> via <code>docker exec</code> &mdash; proof the server stored an executable-extension file, independent of guessing its public URL (which depends on the stack). It deliberately does not attempt to confirm execution/RCE; <code>res.verified</code> covers storage only, and the report says so explicitly.</td></tr>
      <tr><td><code>verify_generic_ssrf</code></td><td>Starts a callback container on the same Docker network as the lab and checks it receives the request &mdash; proof the <em>target server</em> made the outbound call, not the attacker's browser. Recognizes OIDC/OAuth identity providers (Zitadel, Keycloak, Authentik, Dex, ORY Hydra, GLAuth) by Docker image name and switches the vector to <code>redirect_uri</code>/<code>iss</code> when no generic URL parameter was detected.</td></tr>
      <tr><td><code>verify_generic_sqli_blind</code></td><td>Time-based only (no error-based/UNION, which need a known DB engine) &mdash; <code>SLEEP()</code> is the one signal that holds across MySQL/Postgres/SQLite/MSSQL. Hardened against jitter: the median of two baseline (uninjected) requests sets the threshold, and <code>verified=True</code> only when the delay repeats consistently across two independent repeats of the same payload. Tests both <code>AND</code> and <code>OR</code> injection, because <em>CVE-2026-9469</em> showed <code>AND &lt;sleep&gt;</code> never fires against an unauthenticated form with no matching row (MySQL short-circuits); naive <code>OR &lt;sleep&gt;</code> instead re-evaluates once per scanned row, so it's wrapped in a non-correlated subquery to force one evaluation per query (see <code>_sqli_sleep_clause</code>).</td></tr>
      <tr><td><code>verify_generic_xxe</code></td><td>Plants a container canary and tries DOCTYPE, parameter-entity, and SOAP-wrapped variants both as a form field and as a raw <code>application/xml</code>/<code>text/xml</code> body. Falls back to the same out-of-band/blind listener SSRF uses when no variant returns the secret in-band.</td></tr>
      <tr><td><code>verify_generic_open_redirect</code></td><td>Sends with <code>allow_redirects=False</code> and only confirms on a 3xx whose <code>Location</code> contains the exact external domain &mdash; across direct, protocol-relative, backslash, userinfo, whitespace/tab, and trusted-subdomain bypass variants.</td></tr>
      <tr><td><code>verify_generic_host_header_injection</code></td><td>Sends poisoned <code>Host</code>/<code>X-Forwarded-Host</code>/<code>X-Forwarded-Server</code>/<code>X-Host</code> and only confirms if the attacker domain is reflected in the response (password-reset link, absolute URL, canonical tag, redirect <code>Location</code>...) <strong>and</strong> was absent from a clean baseline request &mdash; ruling out a domain that was already in the page for unrelated reasons.</td></tr>
      <tr><td><code>verify_generic_cache_poisoning</code></td><td>Stricter than host-header injection: a 3-step sequence per cache-buster &mdash; (1) clean baseline request, (2) same URL with the poisoned header, (3) <strong>a third, clean request with no poisoned header</strong>. Only confirms if the attacker domain shows up in step 3's response (never sent in that request) and was absent from step 1 &mdash; proof the cache served the poisoned response to an uninvolved request, not just that the header reflects in its own response.</td></tr>
      <tr><td><code>verify_generic_xss</code></td><td>Renders the response in a real headless Chromium (<code>_xss_render</code>) and only confirms if <code>document.title</code> changes to the exact marker &mdash; proof of actual JavaScript execution, not of the payload merely appearing in raw HTML. Tries a set of hand-picked context-breaking payloads plus roughly 500 generalizable variants from PayloadsAllTheThings' <code>xss_alert_identifiable.txt</code>. Pass <code>stored_xss_view_path</code> for the two-step case: the payload is injected at <code>endpoint</code> and execution is checked by rendering a separate view page in the same real browser.</td></tr>
      <tr><td><code>verify_generic_ssti</code></td><td>The payload asks the template engine to compute an arithmetic expression on two random numbers; the result (which never appears anywhere in the payload) showing up in the response is proof of real evaluation, not reflection. Like path traversal, it first scans the source tree for real Flask/Sinatra routes before falling back to the LLM-suggested endpoint.</td></tr>
      <tr><td><code>verify_generic_graphql_bypass</code></td><td>Sends a GraphQL introspection query to confirm the endpoint, then <code>forbidden_query</code> unauthenticated (expects rejection, default 403/401), then the same query with the bypass vector (a header, or a structural trick like <code>prev</code>/<code>next</code> field or <code>__typename</code> abuse) &mdash; confirmed only if that response is 2xx <strong>and</strong> contains <code>confirm_field</code>. Named case: <em>CVE-2026-124427</em> (Craft CMS).</td></tr>
      <tr><td><code>verify_generic_boolean_oracle</code></td><td>Sends the same request with a parameter forced TRUE and forced FALSE; confirms if the byte-length difference between the two responses exceeds a threshold, with direct exfiltration proof if a given <code>confirm_field</code> appears only in the TRUE response. Named case: <em>CVE-2026-27886</em> (Strapi).</td></tr>
      <tr><td><code>verify_generic_cors_misconfig</code></td><td>Compares a request with and without an attacker <code>Origin</code>; confirms only if <code>Access-Control-Allow-Origin</code> reflects that exact origin (not a bare <code>*</code>) <strong>and</strong> <code>Access-Control-Allow-Credentials: true</code> is present together &mdash; reflection alone without the credentials flag is reported as the weaker <code>cors-weak</code> finding instead. Named case: <em>CVE-2025-53092</em> (Strapi).</td></tr>
      <tr><td><code>verify_generic_raw_socket</code></td><td>The one verifier in this table that doesn't assume HTTP at all &mdash; generalizes the "host + endpoint + HTTP payload" axis every other row relies on to "host + port + raw bytes + expected byte response", for binary TCP protocols (ActiveMQ's OpenWire, Jenkins' remote CLI framing, or any other proprietary socket protocol). Two-phase proof like the rest of the table: a discovery payload/response confirms the port speaks the expected protocol, and <code>verified=True</code> only follows a second, separate <code>confirm_payload</code> connection matching <code>confirm_expect</code> &mdash; a port merely answering something is reported as <code>inconclusive</code>, never as confirmed. It is a reusable primitive, not a protocol client itself; <code>workflows/openwire_probe.py</code> is the first protocol-specific wrapper built on it, for ActiveMQ/OpenWire (<em>CVE-2023-46604</em>, CISA KEV). Added because the engine previously had no verifier at all for non-HTTP binary protocols.</td></tr>
    </tbody>
  </table></div>
  <p>Once an HTTP-level confirmation lands, <code>_try_weaponize_generic()</code> makes one further attempt to turn it into impact evidence instead of stopping at "the server behaved differently": for SSTI it swaps the arithmetic payload for an <code>id</code>-exec payload, for SQLi it attempts an error-based <code>version()</code> extraction, and for path-traversal/LFI it attempts to read <code>/proc/version</code>. It never raises and leaves <code>technique: "none"</code> if nothing lands, so a report is never left claiming an escalation that didn't actually happen. Separately, for the <code>missing-authorization</code>/<code>auth-bypass</code>/<code>broken-access-control</code>/<code>idor</code> classes specifically, a confirmed bypass triggers <code>_escalate_missing_auth_impact()</code> to probe what the now-unprotected endpoint can actually do.</p>

  <h3 id="dsl-sqli">CMS Query-DSL-Aware SQLi</h3>
  <p>Several headless/API-first CMSs expose filtering through their <strong>own query DSL</strong> rather than a plain <code>field=value</code> parameter &mdash; Ghost's NQL (<code>filter=slug:[value]</code>), Strapi's <code>filters[field][$eq]=</code>, Directus' <code>filter[field][_eq]=</code>, Payload's <code>where[field][equals]=</code>. A generic SQLi payload stuffed into that parameter is rejected by the DSL's own parser before it ever reaches a vulnerable SQL layer &mdash; confirmed live investigating <em>CVE-2026-26980</em> (Ghost), where the LLM's hypothesis-driven generic payload could never work regardless of wording, because NQL itself rejects a bare quote.</p>
  <p><code>_check_dsl_filter_sqli()</code> (<strong>genericverify.py</strong>) is a shared helper wired into <code>ghostverify.py</code>, <code>strapiverify.py</code>, <code>directusverify.py</code>, and <code>payloadverify.py</code>. It sends two requests built through the caller's own DSL-specific query-string builder: once with a bare random probe value (control, expected clean <code>200</code>) and once with that same probe wrapped in the DSL's own string-literal syntax (e.g. <code>['x']</code> for Ghost) &mdash; the literal's surrounding quote/escape character satisfies the DSL's grammar but can still break a raw-interpolated SQL clause underneath. <code>verified</code> is set only when the control succeeds cleanly <strong>and</strong> the literal-wrapped value alone produces a raw DB-error signature; it is never set when both requests fail identically, which usually just means the field/DSL guess was wrong, not that the CVE is false. When the error-based signal lands, a supplementary boolean TRUE/FALSE differential (closing the same literal with <code>' OR '1'='1</code> vs. <code>' OR '1'='2</code>) adds evidence of real attacker control over the query's outcome, though it does not gate <code>verified</code> on its own.</p>

  <h2 id="rag-layer">Knowledge Base (RAG)</h2>
  <p><code>rag.py</code> indexes <code>binoracle/kb/**/*.md</code> (curated cheat sheets plus imported CTF pwn/reverse-engineering skills) and retrieves the most relevant fragments for a query or for a binary's verified facts. The LLM (in <code>audit</code>, <code>enrich</code>, <code>primitives</code>) consults this index to reason from real documented technique instead of generating from memory. Retrieval is not truth: snippets are reference material, verification still comes from the oracles.</p>
  <p>Retrieval runs in hybrid layers, core deterministic and stdlib-only, the rest opt-in with a graceful fallback if the local model doesn't respond:</p>
  <ul>
    <li><strong>TF-IDF + cosine similarity</strong> (always on), with a boost for matches against the cheat sheet's own name.</li>
    <li><strong>Semantic embeddings</strong> from the local Ollama model, cached on disk: <code>BINORACLE_RAG_EMBED=1</code> (model via <code>BINORACLE_EMBED_MODEL</code>, default <code>nomic-embed-text</code>; any LLM serving <code>/api/embed</code> works).</li>
    <li><strong>LLM query expansion</strong> (related terms): <code>BINORACLE_RAG_EXPAND=1</code>.</li>
    <li><strong>LLM rerank</strong> of candidates: <code>BINORACLE_RAG_RERANK=1</code>.</li>
    <li><code>BINORACLE_RAG_FULL=1</code> turns all three opt-in layers on at once.</li>
  </ul>
  <p>Query it directly from the CLI with <code>binoracle kb &lt;query&gt;</code>, check layer status with <code>binoracle rag</code>, or index a new folder of skills/docs with <code>binoracle learn &lt;dir&gt;</code>.</p>

  <h2 id="report-layer">Report Layer</h2>
  <p><code>report/html.py</code> (~6000 lines) generates three kinds of self-contained HTML reports:</p>
  <ul>
    <li><strong>Binary RE report</strong> (<code>render_html()</code>): KPI dashboard, findings table, mitigation panel, decompiled functions, attack surface.</li>
    <li><strong>CVE investigation report</strong> (<code>render_investigation_page()</code>): CVE hero header, CVSS/status badges, metadata grid, full markdown evidence below.</li>
    <li><strong>Dataset SFT report</strong> (<code>render_dataset_page()</code>): summary + JSONL download button.</li>
  </ul>
  <p>All reports are <em>self-contained</em>: fonts are loaded from Google Fonts, everything else is inline or base64-embedded. No internet connection is needed to open a saved report.</p>

  <h2 id="store">Session Store</h2>
  <p><code>store/session.py</code> provides a SQLite-backed per-binary store (<code>sessions.sqlite</code> under <code>.bin0racle/</code> by default, or <code>BINORACLE_STATE_DIR</code>). Each <code>Finding</code> is a dataclass with title, severity, verdict, evidence, and location, keyed to a hash of the binary's contents so re-running bin0racle on the same target is incremental instead of starting over.</p>

  <h2 id="mcp-layer">MCP Server</h2>
  <p><code>mcp_server.py</code> (~1600 lines) exposes bin0racle's grounded analysis and (authorized) exploit-development workflows as MCP tools (119 of them, from binary triage to a single-CVE autonomous investigation, source-dir static scanning, and firmware/kernel-exploit chain generation). It implements the MCP JSON-RPC 2.0 protocol directly over stdio with <strong>no external MCP package dependency</strong>, matching bin0racle's dependency-light design. See the <a href="mcp-tools.html">MCP Tools Reference</a> for a curated tool list.</p>
  <p>Start the server with:</p>
  <pre><code>binoracle mcp</code></pre>

</main>
</div>"""
    return shell("Architecture: bin0racle docs", "architecture", body, lang_other=("ES", "architecture-es.html"))


def architecture_es_page():
    arch_svg = """<svg viewBox="0 0 900 500" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-height:500px;font-family:system-ui,sans-serif">
  <defs>
    <marker id="arres" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
      <path d="M0,0 L0,6 L8,3 z" fill="#58a6ff"/>
    </marker>
  </defs>
  <rect x="10" y="10" width="880" height="480" rx="12" fill="#161b22" stroke="#30363d"/>
  <!-- Fila 1: CLI -> Orquestador (pipeline por defecto) -> Agente CVE -> Workflows -> MCP -->
  <rect x="30" y="34" width="110" height="60" rx="8" fill="#1f6feb" stroke="#58a6ff"/>
  <text x="85" y="59" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">CLI</text>
  <text x="85" y="77" text-anchor="middle" fill="#b3d4ff" font-size="9.5">binoracle/cli.py</text>
  <rect x="170" y="34" width="170" height="60" rx="8" fill="#0d2847" stroke="#3fb950"/>
  <text x="255" y="55" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="700">Orquestador</text>
  <text x="255" y="70" text-anchor="middle" fill="#8b949e" font-size="9.5">auto_chain.py: run_full_chain()</text>
  <text x="255" y="83" text-anchor="middle" fill="#8b949e" font-size="9.5">pipeline por defecto, 8 etapas</text>
  <rect x="370" y="34" width="140" height="60" rx="8" fill="#0d2847" stroke="#58a6ff"/>
  <text x="440" y="59" text-anchor="middle" fill="#58a6ff" font-size="13" font-weight="700">Agente CVE</text>
  <text x="440" y="77" text-anchor="middle" fill="#8b949e" font-size="9.5">workflows/cve_agent.py</text>
  <rect x="540" y="34" width="140" height="60" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="610" y="59" text-anchor="middle" fill="#bc8cff" font-size="13" font-weight="700">Workflows</text>
  <text x="610" y="77" text-anchor="middle" fill="#8b949e" font-size="9.5">workflows/*.py</text>
  <rect x="710" y="34" width="140" height="60" rx="8" fill="#0d2847" stroke="#3fb950"/>
  <text x="780" y="59" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="700">Servidor MCP</text>
  <text x="780" y="77" text-anchor="middle" fill="#8b949e" font-size="9.5">mcp_server.py</text>
  <!-- Fila 2 -->
  <rect x="30" y="170" width="140" height="60" rx="8" fill="#0d2847" stroke="#d29922"/>
  <text x="100" y="195" text-anchor="middle" fill="#d29922" font-size="13" font-weight="700">Oráculos</text>
  <text x="100" y="213" text-anchor="middle" fill="#8b949e" font-size="9.5">oracles/*.py</text>
  <rect x="220" y="170" width="150" height="60" rx="8" fill="#0d2847" stroke="#f85149"/>
  <text x="295" y="195" text-anchor="middle" fill="#f85149" font-size="13" font-weight="700">Informe / HTML</text>
  <text x="295" y="213" text-anchor="middle" fill="#8b949e" font-size="9.5">report/html.py</text>
  <rect x="420" y="170" width="150" height="60" rx="8" fill="#0d2847" stroke="#58a6ff"/>
  <text x="495" y="195" text-anchor="middle" fill="#58a6ff" font-size="13" font-weight="700">Almacén de sesión</text>
  <text x="495" y="213" text-anchor="middle" fill="#8b949e" font-size="9.5">store/session.py</text>
  <rect x="620" y="170" width="150" height="60" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="695" y="195" text-anchor="middle" fill="#bc8cff" font-size="13" font-weight="700">RAG / KB</text>
  <text x="695" y="213" text-anchor="middle" fill="#8b949e" font-size="9.5">rag.py + kb/*.md</text>
  <!-- Fila 3 / 4 -->
  <rect x="260" y="320" width="400" height="60" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="460" y="345" text-anchor="middle" fill="#8b949e" font-size="13" font-weight="700">Backend LLM</text>
  <text x="460" y="363" text-anchor="middle" fill="#8b949e" font-size="9.5">Qwen local vía Ollama (endpoint compatible con OpenAI)</text>
  <rect x="260" y="410" width="400" height="60" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="460" y="435" text-anchor="middle" fill="#8b949e" font-size="13" font-weight="700">Sandbox Docker</text>
  <text x="460" y="453" text-anchor="middle" fill="#8b949e" font-size="9.5">wpverify · drupalverify · genericverify · autopoc</text>
  <!-- Flechas: cadena fila 1 -->
  <line x1="140" y1="64" x2="168" y2="64" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arres)"/>
  <line x1="340" y1="64" x2="368" y2="64" stroke="#3fb950" stroke-width="1.5" marker-end="url(#arres)"/>
  <line x1="510" y1="64" x2="538" y2="64" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arres)"/>
  <line x1="680" y1="64" x2="708" y2="64" stroke="#3fb950" stroke-width="1.5" marker-end="url(#arres)"/>
  <!-- CLI -> Agente CVE directo (fallback --no-chain), por encima de la fila -->
  <path d="M85,32 L85,20 L440,20 L440,32" fill="none" stroke="#8b949e" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#arres)"/>
  <text x="262" y="16" text-anchor="middle" fill="#8b949e" font-size="9">fallback --no-chain</text>
  <!-- fila1 -> fila2 -->
  <line x1="440" y1="94" x2="130" y2="168" stroke="#d29922" stroke-width="1.5" marker-end="url(#arres)"/>
  <line x1="420" y1="94" x2="310" y2="168" stroke="#f85149" stroke-width="1.5" marker-end="url(#arres)"/>
  <line x1="460" y1="94" x2="480" y2="168" stroke="#58a6ff" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#arres)"/>
  <line x1="630" y1="94" x2="680" y2="168" stroke="#bc8cff" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#arres)"/>
  <!-- fila2 -> fila3/4 -->
  <line x1="440" y1="230" x2="440" y2="318" stroke="#30363d" stroke-width="1.5" marker-end="url(#arres)"/>
  <line x1="610" y1="230" x2="500" y2="318" stroke="#30363d" stroke-width="1.5" marker-end="url(#arres)"/>
  <line x1="610" y1="230" x2="500" y2="408" stroke="#30363d" stroke-width="1.5" stroke-dasharray="5,2" marker-end="url(#arres)"/>
</svg>"""

    body = f"""
<div class="doc-layout">
{wiki_sidebar("architecture", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Arquitectura</h1>
  <p class="page-lead">bin0racle está construido como un paquete Python modular en capas. Cada capa tiene una única responsabilidad: la CLI las conecta entre sí, pero cada componente se puede importar y usar de forma independiente.</p>

  <div style="margin:1.5rem 0;border:1px solid var(--brd);border-radius:var(--r);overflow:hidden;padding:1.5rem;background:var(--surf)">
    {arch_svg}
  </div>
  <p style="font-size:.82rem;color:var(--muted);text-align:center;margin-top:.25rem">Figura 1. Mapa de componentes. Las flechas continuas son rutas de datos principales. Las discontinuas son rutas opcionales/perezosas.</p>

  <h2 id="components">Componentes de un vistazo</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>Componente</th><th>Archivo / Paquete</th><th>Responsabilidad</th></tr></thead>
    <tbody>
      <tr><td><code>cli.py</code></td><td>binoracle/cli.py</td><td>Parseo de argumentos, despacho de comandos, formato de salida en terminal</td></tr>
      <tr><td>Agente CVE</td><td>workflows/cve_agent.py</td><td>Investigación de CVE de extremo a extremo: consulta NVD → hipótesis del LLM → laboratorio Docker → verificación</td></tr>
      <tr><td>Workflows</td><td>workflows/*.py</td><td>Workflows de RE de binarios: autopwn, cveplan, wpverify, drupalverify, firmware, kernel, finetune…</td></tr>
      <tr><td>Oráculos</td><td>oracles/*.py</td><td>Extracción de datos fundamentada: radare2 (<code>static_r2.py</code>), angr (<code>symbolic_angr.py</code>), fallback de capstone, metadata ELF/PE (<code>elf_meta.py</code>, <code>pe_meta.py</code>), debugger dinámico/Frida</td></tr>
      <tr><td>Informe</td><td>report/html.py</td><td>Generación de informes HTML autocontenidos (CVE, binario, dataset)</td></tr>
      <tr><td>Almacén de sesión</td><td>store/session.py</td><td>Almacén por binario respaldado por SQLite para hechos fundamentados y <code>Finding</code>s verificados, de modo que re-ejecutar bin0racle sobre el mismo objetivo sea incremental</td></tr>
      <tr><td>RAG / KB</td><td>rag.py + kb/</td><td>Generación aumentada por recuperación: busca en la base de conocimiento en markdown contexto de técnica</td></tr>
      <tr><td>Servidor MCP</td><td>mcp_server.py</td><td>Expone cada herramienta como un endpoint MCP para Claude Desktop / VS Code / Zed</td></tr>
    </tbody>
  </table></div>

  <h2 id="diagram">Diagrama de arquitectura</h2>
  <p>El diagrama de arriba muestra dos pipelines principales que recorren la arquitectura:</p>
  <ol>
    <li><strong>Pipeline de CVE:</strong> CLI → Agente CVE → Oráculos + LLM + Docker → Informe + Almacén</li>
    <li><strong>Pipeline de RE de Binarios:</strong> CLI → Workflows → Oráculos + LLM → Hallazgos → Informe</li>
  </ol>
  <p>Ambos pipelines comparten el mismo backend LLM, el almacén de sesión, el corpus RAG y el generador de informes HTML. El servidor MCP envuelve cada herramienta y la expone a asistentes de IA como Claude.</p>

  <h2 id="data-flow">Flujo de datos</h2>
  <p>Cuando ejecutas <code>binoracle cve CVE-2024-1234 -o report.html</code>, sucede lo siguiente:</p>
  <ol>
    <li><strong>cli.py</strong> parsea el comando y llama a <code>cmd_cve(args, config)</code>.</li>
    <li>Por defecto, <code>cmd_cve</code> llama a <code>run_full_chain()</code> en <strong>workflows/auto_chain.py</strong> &mdash; el mismo pipeline autónomo documentado en la página de <a href="cve-chains-es.html">Cadenas de CVEs</a>. Se ejecuta como una secuencia numerada de 8 etapas (con varias sub-etapas condicionales): <strong>1. Intelligence</strong> (consulta a NVD: CVSS, severidad, vector, descripción), <strong>2. LLM Hypothesis</strong> (objetivo, entrada disparadora, clase de vulnerabilidad, plan de ataque &mdash; refinado correlacionando con CVEs adyacentes/similares ya verificados y extrayendo endpoints directamente de la descripción de NVD), <strong>3. Classify</strong> (asigna un ecosistema/clase de vulnerabilidad que enruta la siguiente etapa), <strong>4. Patch diff</strong> (cuando se conoce el commit del parche, compara el código vulnerable contra el parcheado para sembrar datos reales de PoC; cuando no existe PoC público, el constructor de hipótesis sin PoC se fundamenta directamente en el texto real de ese diff en vez de solo en la prosa de NVD, de forma que el endpoint/parámetro que adivina sale del código realmente modificado y no de una paráfrasis), <strong>5. Core investigation</strong> (construye el laboratorio Docker para el ecosistema del objetivo y ejecuta el PoC, con re-hipótesis automática del LLM, una prueba diferencial vulnerable-vs-parcheado y fuzzing de parámetros como fallback ante fallos, más una pasada de escalada de impacto post-verificación una vez confirmado), <strong>6. Enrich</strong> (inteligencia de OSV/Nuclei/PoC-in-GitHub), <strong>7. Report</strong>, y <strong>8. Done</strong> (registra el resultado, puntúa la confianza del motor, dispara las notificaciones configuradas).</li>
    <li>Pasa <code>--no-chain</code> para saltarte todo eso y usar el pipeline antiguo de una sola pasada: <code>investigate_cve()</code> en <strong>cve_agent.py</strong> obtiene el CVE de NVD, consulta al LLM por una hipótesis, descarga un PoC público si existe, la fundamenta estáticamente en el código fuente real descargado, y construye+ejecuta un único laboratorio Docker &mdash; sin las etapas de correlación, prueba diferencial, fuzzing o enriquecimiento de la cadena. Este es también el pipeline por defecto de <code>investigate-batch</code> e <code>investigate-watch</code> (requieren el flag explícito <code>--chain</code> para activar <code>run_full_chain()</code> en su lugar).</li>
    <li>En ambos casos, la evidencia del resultado vive en un objeto <code>Investigation</code> (pasada única) o <code>ChainResult</code> (cadena), cacheado en disco bajo <code>~/.cache/binoracle/investigations/</code>.</li>
    <li><code>render_investigation()</code> (en cve_agent.py) genera el informe en markdown. <code>render_investigation_page()</code> (en <strong>report/html.py</strong>) lo envuelve en la plantilla HTML profesional.</li>
    <li>El HTML se escribe en la ruta que pasaste con <code>-o</code>. La terminal solo muestra el recuadro de veredicto y la confirmación de la ruta guardada.</li>
  </ol>

  <h2 id="cli-layer">Capa CLI</h2>
  <p><code>binoracle/cli.py</code> es el único punto de entrada. Define subcomandos usando subparsers de <code>argparse</code>:</p>
  <pre><code>binoracle investigate &lt;CVE-ID&gt; [--binary elf] [-o report.html] [--json evidence.json]
binoracle investigate-batch &lt;CVE-ID&gt; [&lt;CVE-ID&gt; ...] [--parallel 2]
binoracle cve-chain &lt;CVE-ID&gt; [&lt;CVE-ID&gt; ...] [--out dir]
binoracle view &lt;binary&gt;
binoracle analyze &lt;file&gt;
binoracle triage &lt;binary&gt;
binoracle hunt &lt;binary&gt;
binoracle firmware &lt;image&gt; [--out dir]
binoracle kernel-exploit [&lt;CVE-ID&gt;] [--primitive ret2usr|uaf_driver|...]
binoracle finetune [--reports-dir dir] [--model id] [--out dir]
binoracle mcp</code></pre>
  <p>Cada handler de subcomando (<code>cmd_investigate</code>, <code>cmd_firmware</code>, …) es una función simple que recibe <code>(args, config)</code> y no devuelve nada. El código de salida se fija con <code>sys.exit()</code> solo ante errores explícitos.</p>
  <p>El objeto <code>config</code> se construye a partir de variables de entorno y <code>~/.config/binoracle/config.toml</code>. No se requiere ningún archivo de configuración: se aplican valores por defecto razonables para todo salvo la URL del backend LLM.</p>

  <h2 id="agent-layer">Capa de agente</h2>
  <p><code>workflows/cve_agent.py</code> es, de lejos, el archivo más grande del proyecto (~24.000 líneas). Contiene:</p>
  <ul>
    <li>El dataclass <code>Investigation</code>: el modelo de datos central de una investigación de CVE.</li>
    <li><code>investigate_cve()</code>: el orquestador principal del pipeline de pasada única (ver <a href="#data-flow">Flujo de datos</a>). Es una función simple, no una clase. Todo el estado vive en el objeto <code>Investigation</code> pasado por referencia a través de los helpers.</li>
    <li>No hay una función pública limpia por cada paso: la mayor parte del trabajo real vive en helpers privados con prefijo <code>_</code>, uno por ecosistema &mdash; p. ej. <code>_scaffold_pip_lab()</code>, <code>_scaffold_npm_lab()</code>, <code>_scaffold_maven_lab()</code>, <code>_scaffold_gem_lab()</code>, <code>_scaffold_go_lab()</code>, <code>_scaffold_rust_lab()</code>, <code>_scaffold_dotnet_lab()</code>, <code>_scaffold_php_lab()</code>, <code>_scaffold_httpd_lab()</code> para la etapa del laboratorio Docker. <code>fetch_public_poc_source()</code> descarga un PoC público y <code>_attach_grounded_source_snippets()</code> hace la fundamentación en el código fuente. <code>render_investigation()</code> es la única función pública limpia que queda, para renderizar el informe final en markdown.</li>
    <li>La cache de investigaciones (lectura/escritura de JSON en <code>~/.cache/binoracle/investigations/</code>).</li>
  </ul>
  <p>El agente nunca llama a la CLI ni al servidor MCP. Solo conoce el dataclass <code>Investigation</code> y las funciones de paso. Esto lo mantiene testeable de forma aislada.</p>

  <h2 id="llm-escalation">Escalada de modelo (Stage 5b)</h2>
  <p>La re-hipótesis automática del LLM en la Etapa 5 (Stage 5b, el reintento que se dispara cuando el primer intento de la Etapa 5 no verifica &mdash; ver <a href="#data-flow">Flujo de datos</a>) puede escalar ese reintento a un modelo más grande y lento cuando se configura <code>BINORACLE_ESCALATION_MODEL</code>. <code>make_escalation_backend()</code> (<strong>llm/__init__.py</strong>) refleja a <code>make_fast_backend()</code> en la dirección opuesta: en vez de cambiar calidad de razonamiento por velocidad en tareas baratas y frecuentes, cambia velocidad por calidad de razonamiento en una única llamada costosa que solo se ejecuta después de que la Etapa 5 ya haya fallado &mdash; donde la espera extra ya se está pagando por el reintento, sin importar qué modelo la haga. Sin configurar por defecto, así que nada cambia salvo que se active explícitamente.</p>
  <p>La decisión de escalar es automática y guiada por señales, no un cambio de modelo general, y se basa en dos cosas calculadas en <strong>workflows/auto_chain.py</strong>:</p>
  <ul>
    <li>La categoría <code>failure_reason</code> de <code>_extract_failure_context()</code>. La escalada solo se dispara para <code>wrong_body</code>/<code>unknown</code> &mdash; la petición llegó a código real y respondió con normalidad, pero nada en la respuesta confirmó la hipótesis, lo que apunta a la hipótesis misma (endpoint/parámetro/payload) y no a la infraestructura. Nunca se dispara para <code>403</code>/<code>404</code>/<code>timeout</code>/<code>container_crash</code>/<code>server_error</code>: un modelo más listo frente al mismo objetivo inalcanzable falla igual, así que escalar ahí solo añadiría latencia sin beneficio.</li>
    <li>La confianza real de pre-validación, ahora efectivamente propagada en vez de descartada. El propio chequeo de sanidad con el modelo rápido de la hipótesis original en <code>cve_agent.py</code> (<code>_pre_attempt_validate()</code>) calculaba este puntaje y lo tiraba antes de que la Etapa 5 llegara a ejecutarse; ahora se guarda en <code>result.evidence["pre_validate_confidence"]</code> y Stage 5b lo lee de vuelta. Una confianza por debajo de <code>0.4</code> escala sin importar la categoría de fallo anterior &mdash; evidencia directa de primera mano de que la hipótesis ya era dudosa, independientemente de qué síntoma HTTP terminó produciendo.</li>
  </ul>
  <p>Esto se validó en vivo comparando <code>qwen2.5-coder:7b</code> contra <code>qwen2.5-coder:14b</code> sobre los mismos CVEs: en <em>CVE-2024-1561</em> el modelo 7b leyó mal la clase de vulnerabilidad como SQLi donde el 14b identificó correctamente una lectura de fichero; en <em>CVE-2025-55182</em> la hipótesis del 7b era inutilizablemente vaga mientras que el 14b identificó correctamente RCE y detectó la cabecera real <code>Next-Action</code> del PoC. Ambos son exactamente el caso <code>wrong_body</code>/baja-confianza que escala esta lógica &mdash; y exactamente por qué el modelo más grande se reserva para ese caso en vez de ejecutarse en cada llamada, donde la mayoría de los fallos son de presupuesto/infraestructura y un modelo más grande solo empeora el timeout.</p>

  <h2 id="oracle-layer">Capa de oráculos</h2>
  <p>Los oráculos son envoltorios finos sobre herramientas externas que devuelven datos estructurados:</p>
  <ul>
    <li><code>oracles/r2session.py</code>: gestiona sesiones r2pipe contra un binario, ejecutando comandos de radare2 y cacheando resultados durante la vida del binario.</li>
    <li><code>oracles/static_r2.py</code> (<code>R2Oracle</code>): checksec vía radare2 (<code>r2_checksec</code>: NX, PIE/PIC, canary), símbolos, desensamblado y pistas heurísticas de bypass.</li>
    <li><code>oracles/symbolic_angr.py</code> (<code>AngrOracle</code>): ejecución simbólica con angr. Se usa para probar alcanzabilidad y calcular offsets exactos de desbordamiento de pila.</li>
    <li><code>oracles/capstone_fallback.py</code>: fallback de desensamblado cuando r2 no está instalado.</li>
    <li><code>oracles/pe_meta.py</code>: análisis de cabecera PE (arquitectura, flags NX/ASLR vía <code>DllCharacteristics</code>, secciones).</li>
    <li><code>oracles/elf_meta.py</code> (<code>ElfMetaOracle</code>): análisis ELF (cabeceras, secciones, símbolos).</li>
  </ul>
  <p>Todos los oráculos se <em>importan de forma perezosa</em>: solo cargan cuando la herramienta que envuelven está realmente disponible. La falta de un oráculo nunca hace caer a bin0racle; degrada con elegancia a lo que esté instalado.</p>

  <h2 id="web-verify">Verificación Genérica de Vulnerabilidades Web</h2>
  <p>Los CVEs específicos de CMS (WordPress, Drupal, Joomla, ...) se verifican con un módulo a medida que conoce el flujo de login y el esquema de base de datos del objetivo (<code>wpverify.py</code> y sus análogos). Para todo lo demás &mdash; un CVE en un paquete arbitrario que trae su propio Dockerfile/compose &mdash; <code>workflows/genericverify.py</code> (~16.600 líneas) ofrece una función <code>verify_generic_*</code> por clase de vulnerabilidad. Cada una levanta el contenedor real del objetivo vía <code>_bootstrap_generic_lab()</code> y lo ataca por HTTP; lo que cambia según la clase es <strong>qué cuenta como prueba</strong>, porque ninguna puede asumir un stack concreto (Python/Node/Go/PHP/Java/Ruby se comportan de forma distinta en cuanto se pasa de "enviar una petición HTTP"). La tabla siguiente está fundamentada directamente en el docstring y la lógica de cada función &mdash; los CVE en cursiva son los que su propio docstring nombra como el caso concreto que motivó o validó el mecanismo.</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Clase</th><th>Mecanismo y qué cuenta como prueba</th></tr></thead>
    <tbody>
      <tr><td><code>verify_generic_command_injection</code></td><td>Planta un fichero canario dentro del contenedor real vía <code>docker exec</code> tras la petición HTTP &mdash; todos los lenguajes escriben a disco igual, así que esta única comprobación vale para cualquier stack. El <code>auth_required</code> opcional dispara un intento de login automático (bearer token o cookie de sesión) primero.</td></tr>
      <tr><td><code>verify_generic_path_traversal</code></td><td>Misma idea de fichero canario, variando profundidad/codificación de <code>../</code>. Antes de confiar en el endpoint sugerido por el LLM, escanea el árbol de fuentes buscando rutas reales (Rack::Static, Sinatra, Flask) &mdash; necesario para <em>CVE-2025-27610</em> (Rack::Static), donde la ruta vulnerable <code>/static/</code> nunca aparece en la descripción de NVD y el LLM adivina <code>/cgi-bin/</code> en su lugar. <code>query_suffix</code> existe específicamente para <em>CVE-2025-30208</em> (Vite): añadir <code>?import&amp;</code> elude su allow-list de <code>@fs</code>.</td></tr>
      <tr><td><code>verify_generic_lfi_rce</code></td><td>Una clase distinta y más fuerte que path traversal: confirma LFI escalado a <strong>ejecución</strong> mediante envenenamiento del log de acceso (el servidor registra el <code>User-Agent</code> de cada petición sin sanear; un <code>include()</code>/<code>require()</code> vulnerable sobre ese log lo ejecuta como código). La prueba exige que la <em>salida</em> del código inyectado aparezca en la respuesta &mdash; que el payload simplemente se refleje solo demostraría que el fichero se leyó, no que se ejecutó como código.</td></tr>
      <tr><td><code>verify_generic_idor</code></td><td>Deliberadamente más débil que los verificadores de IDOR específicos de CMS: sin un flujo de login genérico para un stack arbitrario, solo puede mostrar que dos IDs distintos, pedidos sin sesión, devuelven contenido realmente distinto (no un mismo 403/404 genérico para ambos) &mdash; no que un usuario real sin permisos accedió al recurso de otro. Fija <code>res.ok</code>, nunca <code>res.verified</code>, precisamente para que un informe no confunda esta señal más débil con una toma de cuenta real demostrada con dos cuentas reales.</td></tr>
      <tr><td><code>verify_generic_file_upload</code></td><td>Sube un fichero benigno con doble extensión (p. ej. <code>poc.php.jpg</code>) cuyo contenido solo imprime un secreto aleatorio, y luego busca ese secreto exacto <em>dentro del contenedor</em> vía <code>docker exec grep</code> &mdash; prueba de que el servidor guardó un fichero con extensión ejecutable, sin depender de adivinar su URL pública (que sí depende del stack). Deliberadamente no intenta confirmar ejecución/RCE; <code>res.verified</code> cubre solo el almacenamiento, y el informe lo deja explícito.</td></tr>
      <tr><td><code>verify_generic_ssrf</code></td><td>Levanta un contenedor callback en la misma red Docker que el laboratorio y comprueba que recibe la petición &mdash; prueba de que fue el <em>servidor objetivo</em> quien hizo la llamada saliente, no el navegador del atacante. Reconoce proveedores de identidad OIDC/OAuth (Zitadel, Keycloak, Authentik, Dex, ORY Hydra, GLAuth) por el nombre de la imagen Docker y cambia el vector a <code>redirect_uri</code>/<code>iss</code> cuando no se detectó ningún parámetro de URL genérico.</td></tr>
      <tr><td><code>verify_generic_sqli_blind</code></td><td>Solo ciega por tiempo (sin error-based/UNION, que exigen conocer el motor de BD) &mdash; <code>SLEEP()</code> es la única señal que vale igual en MySQL/Postgres/SQLite/MSSQL. Endurecida contra el jitter: la mediana de dos peticiones de control (sin inyección) fija el umbral, y <code>verified=True</code> solo si el retraso se repite de forma consistente en dos repeticiones independientes del mismo payload. Prueba tanto <code>AND</code> como <code>OR</code>, porque <em>CVE-2026-9469</em> demostró que <code>AND &lt;sleep&gt;</code> nunca se dispara contra un formulario sin autenticar que no coincide con ninguna fila real (MySQL corta el <code>AND</code> antes de llegar a evaluar <code>SLEEP()</code>); un <code>OR &lt;sleep&gt;</code> ingenuo, en cambio, se reevalúa una vez por cada fila escaneada, así que se envuelve en una subconsulta sin correlación para forzar una sola evaluación por consulta (ver <code>_sqli_sleep_clause</code>).</td></tr>
      <tr><td><code>verify_generic_xxe</code></td><td>Planta un canario en el contenedor y prueba variantes de DOCTYPE normal, parámetro-entidad y envuelta en SOAP, tanto como campo de formulario como cuerpo crudo <code>application/xml</code>/<code>text/xml</code>. Cae al mismo listener OOB/ciego que usa SSRF si ninguna variante devuelve el secreto en banda.</td></tr>
      <tr><td><code>verify_generic_open_redirect</code></td><td>Envía con <code>allow_redirects=False</code> y solo confirma ante un 3xx cuyo <code>Location</code> contenga el dominio externo exacto &mdash; a través de variantes directa, protocol-relative, backslash, userinfo, espacios/tabs y subdominio del host confiable.</td></tr>
      <tr><td><code>verify_generic_host_header_injection</code></td><td>Envía <code>Host</code>/<code>X-Forwarded-Host</code>/<code>X-Forwarded-Server</code>/<code>X-Host</code> envenenados y solo confirma si el dominio atacante se refleja en la respuesta (enlace de reseteo de contraseña, URL absoluta, etiqueta canonical, <code>Location</code> de redirect...) <strong>y</strong> estaba ausente en una petición baseline limpia &mdash; descartando un dominio que ya estuviera en la página por otra razón.</td></tr>
      <tr><td><code>verify_generic_cache_poisoning</code></td><td>Más estricta que host-header injection: una secuencia de 3 pasos por cache-buster &mdash; (1) petición baseline limpia, (2) misma URL con la cabecera envenenada, (3) <strong>una tercera petición limpia, sin la cabecera envenenada</strong>. Solo confirma si el dominio atacante aparece en la respuesta del paso 3 (que nunca lo envió) y estaba ausente en el paso 1 &mdash; prueba de que la caché sirvió la respuesta envenenada a una petición ajena, no solo que la cabecera se refleja en su propia respuesta.</td></tr>
      <tr><td><code>verify_generic_xss</code></td><td>Renderiza la respuesta en un Chromium headless real (<code>_xss_render</code>) y solo confirma si <code>document.title</code> cambia al marcador exacto &mdash; prueba de ejecución real de JavaScript, no de que el payload simplemente aparezca en el HTML crudo. Prueba un conjunto de payloads elegidos a mano que rompen contexto más unas 500 variantes generalizables de <code>xss_alert_identifiable.txt</code> de PayloadsAllTheThings. Para el caso en dos pasos, se pasa <code>stored_xss_view_path</code>: el payload se inyecta en <code>endpoint</code> y la ejecución se comprueba renderizando una página de vista separada en el mismo navegador real.</td></tr>
      <tr><td><code>verify_generic_ssti</code></td><td>El payload pide al motor de plantillas que calcule una expresión aritmética con dos números aleatorios; que el resultado (que no aparece en ningún punto del payload) salga en la respuesta es prueba de evaluación real, no de reflejo. Igual que path traversal, primero escanea el árbol de fuentes buscando rutas Flask/Sinatra reales antes de recurrir al endpoint sugerido por el LLM.</td></tr>
      <tr><td><code>verify_generic_graphql_bypass</code></td><td>Envía una query de introspección GraphQL para confirmar el endpoint, luego <code>forbidden_query</code> sin autenticar (espera rechazo, 403/401 por defecto), y luego la misma query con el vector de bypass (una cabecera, o un truco estructural como abuso del campo <code>prev</code>/<code>next</code> o de <code>__typename</code>) &mdash; confirmado solo si esa respuesta es 2xx <strong>y</strong> contiene <code>confirm_field</code>. Caso documentado: <em>CVE-2026-124427</em> (Craft CMS).</td></tr>
      <tr><td><code>verify_generic_boolean_oracle</code></td><td>Envía la misma petición con un parámetro forzado a TRUE y a FALSE; confirma si la diferencia de bytes entre ambas respuestas supera un umbral, con prueba directa de exfiltración si un <code>confirm_field</code> dado aparece solo en la respuesta TRUE. Caso documentado: <em>CVE-2026-27886</em> (Strapi).</td></tr>
      <tr><td><code>verify_generic_cors_misconfig</code></td><td>Compara una petición con y sin <code>Origin</code> atacante; confirma solo si <code>Access-Control-Allow-Origin</code> refleja ese origen exacto (no un <code>*</code> genérico) <strong>y</strong> <code>Access-Control-Allow-Credentials: true</code> está presente a la vez &mdash; la reflexión sola sin el flag de credenciales se reporta como el hallazgo más débil <code>cors-weak</code>. Caso documentado: <em>CVE-2025-53092</em> (Strapi).</td></tr>
      <tr><td><code>verify_generic_raw_socket</code></td><td>El único verificador de esta tabla que no asume HTTP en ningún punto &mdash; generaliza el eje "host + endpoint + payload HTTP" del resto de filas a "host + puerto + bytes crudos + patrón de respuesta esperado", para protocolos binarios sobre TCP (el OpenWire de ActiveMQ, el framing del CLI remoto de Jenkins, o cualquier otro protocolo propietario de socket). Prueba de dos fases igual que el resto de la tabla: un payload/respuesta de descubrimiento confirma que el puerto habla el protocolo esperado, y <code>verified=True</code> solo se marca tras una segunda conexión separada con <code>confirm_payload</code> que coincide con <code>confirm_expect</code> &mdash; un puerto que simplemente responde algo se reporta como <code>inconclusive</code>, nunca como confirmado. Es una primitiva reutilizable, no un cliente de protocolo en sí mismo; <code>workflows/openwire_probe.py</code> es el primer wrapper específico de protocolo construido encima, para ActiveMQ/OpenWire (<em>CVE-2023-46604</em>, CISA KEV). Se añadió porque el motor antes no tenía ningún verificador para protocolos binarios no-HTTP.</td></tr>
    </tbody>
  </table></div>
  <p>En cuanto se logra una confirmación a nivel HTTP, <code>_try_weaponize_generic()</code> hace un intento más por convertirla en evidencia de impacto, en vez de quedarse en "el servidor se comportó de forma distinta": para SSTI sustituye el payload aritmético por uno de ejecución de <code>id</code>, para SQLi intenta una extracción error-based de <code>version()</code>, y para path-traversal/LFI intenta leer <code>/proc/version</code>. Nunca lanza una excepción y deja <code>technique: "none"</code> si nada funciona, de modo que un informe nunca termina afirmando una escalada que en realidad no ocurrió. Por separado, para las clases <code>missing-authorization</code>/<code>auth-bypass</code>/<code>broken-access-control</code>/<code>idor</code> específicamente, un bypass confirmado dispara <code>_escalate_missing_auth_impact()</code> para sondear qué puede hacer de verdad el endpoint ahora desprotegido.</p>

  <h3 id="dsl-sqli">SQLi consciente del DSL de consulta de CMS</h3>
  <p>Varios CMS headless/API-first exponen el filtrado a través de su <strong>propio DSL de consulta</strong> en vez de un parámetro plano <code>campo=valor</code> &mdash; el NQL de Ghost (<code>filter=slug:[valor]</code>), los <code>filters[campo][$eq]=</code> de Strapi, el <code>filter[campo][_eq]=</code> de Directus, el <code>where[campo][equals]=</code> de Payload. Un payload de SQLi genérico metido en ese parámetro es rechazado por el propio parser del DSL antes de llegar siquiera a una capa SQL vulnerable &mdash; confirmado en vivo investigando <em>CVE-2026-26980</em> (Ghost), donde el payload genérico guiado por la hipótesis del LLM nunca podía funcionar sin importar cómo se formulara, porque el propio NQL rechaza una comilla suelta.</p>
  <p><code>_check_dsl_filter_sqli()</code> (<strong>genericverify.py</strong>) es un helper compartido conectado a <code>ghostverify.py</code>, <code>strapiverify.py</code>, <code>directusverify.py</code> y <code>payloadverify.py</code>. Envía dos peticiones construidas con el propio constructor de query-string específico del DSL del llamador: una con un valor de prueba aleatorio desnudo (control, se espera un <code>200</code> limpio) y otra con ese mismo valor envuelto en la sintaxis de literal de cadena propia del DSL (p. ej. <code>['x']</code> para Ghost) &mdash; la comilla/carácter de escape que envuelve al literal satisface la gramática del DSL pero puede seguir rompiendo una cláusula SQL interpolada sin saneamiento por debajo. <code>verified</code> solo se fija cuando el control tiene éxito limpiamente <strong>y</strong> el valor envuelto en el literal por sí solo produce una firma de error de BD real; nunca se fija cuando ambas peticiones fallan de forma idéntica, lo que normalmente solo significa que la suposición de campo/DSL era incorrecta, no que el CVE sea falso. Cuando la señal error-based se confirma, un diferencial booleano TRUE/FALSE complementario (cerrando el mismo literal con <code>' OR '1'='1</code> frente a <code>' OR '1'='2</code>) añade evidencia de control real del atacante sobre el resultado de la consulta, aunque no condiciona por sí solo <code>verified</code>.</p>

  <h2 id="rag-layer">Base de conocimiento (RAG)</h2>
  <p><code>rag.py</code> indexa <code>binoracle/kb/**/*.md</code> (cheat sheets curados más skills de pwn/ingeniería inversa de CTF importadas) y recupera los fragmentos más relevantes para una consulta o para los hechos verificados de un binario. El LLM (en <code>audit</code>, <code>enrich</code>, <code>primitives</code>) consulta este índice para razonar a partir de técnica real documentada en lugar de generar de memoria. La recuperación no es verdad: los fragmentos son material de referencia, la verificación sigue viniendo de los oráculos.</p>
  <p>La recuperación corre en capas híbridas, el núcleo determinista y solo con stdlib, el resto opcional con fallback elegante si el modelo local no responde:</p>
  <ul>
    <li><strong>TF-IDF + similitud coseno</strong> (siempre activo), con un impulso para coincidencias contra el propio nombre del cheat sheet.</li>
    <li><strong>Embeddings semánticos</strong> del modelo local de Ollama, cacheados en disco: <code>BINORACLE_RAG_EMBED=1</code> (modelo vía <code>BINORACLE_EMBED_MODEL</code>, por defecto <code>nomic-embed-text</code>; funciona con cualquier LLM que sirva <code>/api/embed</code>).</li>
    <li><strong>Expansión de consulta con LLM</strong> (términos relacionados): <code>BINORACLE_RAG_EXPAND=1</code>.</li>
    <li><strong>Rerank de candidatos con LLM</strong>: <code>BINORACLE_RAG_RERANK=1</code>.</li>
    <li><code>BINORACLE_RAG_FULL=1</code> activa las tres capas opcionales a la vez.</li>
  </ul>
  <p>Consúltala directamente desde la CLI con <code>binoracle kb &lt;consulta&gt;</code>, comprueba el estado de las capas con <code>binoracle rag</code>, o indexa una carpeta nueva de skills/docs con <code>binoracle learn &lt;dir&gt;</code>.</p>

  <h2 id="report-layer">Capa de informes</h2>
  <p><code>report/html.py</code> (~6000 líneas) genera tres tipos de informes HTML autocontenidos:</p>
  <ul>
    <li><strong>Informe de RE de binarios</strong> (<code>render_html()</code>): dashboard de KPIs, tabla de hallazgos, panel de mitigaciones, funciones decompiladas, superficie de ataque.</li>
    <li><strong>Informe de investigación de CVE</strong> (<code>render_investigation_page()</code>): cabecera hero del CVE, badges de CVSS/estado, grid de metadatos, evidencia completa en markdown debajo.</li>
    <li><strong>Informe de dataset SFT</strong> (<code>render_dataset_page()</code>): resumen + botón de descarga del JSONL.</li>
  </ul>
  <p>Todos los informes son <em>autocontenidos</em>: las fuentes se cargan desde Google Fonts, todo lo demás va inline o embebido en base64. No se necesita conexión a internet para abrir un informe guardado.</p>

  <h2 id="store">Almacén de sesión</h2>
  <p><code>store/session.py</code> provee un almacén por binario respaldado por SQLite (<code>sessions.sqlite</code> bajo <code>.bin0racle/</code> por defecto, o <code>BINORACLE_STATE_DIR</code>). Cada <code>Finding</code> es un dataclass con título, severidad, veredicto, evidencia y ubicación, indexado por un hash del contenido del binario, de modo que re-ejecutar bin0racle sobre el mismo objetivo sea incremental en vez de empezar de cero.</p>

  <h2 id="mcp-layer">Servidor MCP</h2>
  <p><code>mcp_server.py</code> (~1600 líneas) expone el análisis fundamentado de bin0racle y sus workflows de desarrollo de exploits (autorizados) como herramientas MCP (119 de ellas, desde triage de binarios hasta investigación autónoma de una sola CVE, escaneo estático de directorios, y generación de cadenas de exploit de firmware y kernel). Implementa el protocolo MCP JSON-RPC 2.0 directamente sobre stdio <strong>sin dependencia externa del paquete MCP</strong>, acorde al diseño de bin0racle con pocas dependencias. Ver la <a href="mcp-tools-es.html">Referencia de herramientas MCP</a> para un listado curado.</p>
  <p>Arranca el servidor con:</p>
  <pre><code>binoracle mcp</code></pre>

</main>
</div>"""
    return shell("Arquitectura: documentación bin0racle", "architecture", body, lang_other=("EN", "architecture.html"))


# ---------------------------------------------------------------------------
# Getting Started page
# ---------------------------------------------------------------------------
def getting_started_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("getting-started", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Getting Started</h1>
  <p class="page-lead">Requirements, install, and your first CVE investigation: fully local, no paid APIs.</p>

  <h2 id="requirements">Requirements</h2>
  <ul>
    <li>Python &ge;3.10</li>
    <li>A local <a href="https://ollama.com" target="_blank" rel="noopener">Ollama</a> install (bin0racle talks to it through Ollama's OpenAI-compatible endpoint, no cloud LLM calls)</li>
    <li>Docker (for the ephemeral CVE verification labs and binary analysis sandboxes)</li>
  </ul>

  <h2 id="install">Install</h2>
  <pre><code>git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt           # openai, requests, docker, Pillow, markdown, bs4
curl -fsSL https://ollama.com/install.sh | sh &amp;&amp; ollama pull qwen2.5-coder:7b

export BINORACLE_BACKEND=openai
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b</code></pre>
  <p><code>BINORACLE_BACKEND=openai</code> is not a contradiction of "fully local": Ollama serves an OpenAI-compatible API at <code>127.0.0.1:11434</code>, and bin0racle's LLM client speaks that wire format. No request ever leaves the machine.</p>
  <p><code>Pillow</code> is required for terminal and HTTP screenshot generation in HTML reports. It's included in <code>requirements.txt</code>.</p>

  <h2 id="verify-setup">Verify the setup</h2>
  <pre><code>binoracle doctor</code></pre>
  <p>Prints availability of Ollama/the configured LLM backend, Docker, and optional analysis packages (e.g. the <code>cvss</code> package for CVSS 4.0 scoring), a quick sanity check before running anything real.</p>

  <h2 id="first-run">Your first CVE investigation</h2>
  <pre><code>binoracle investigate CVE-2024-1071 --html report.html</code></pre>
  <p>This runs the full autonomous pipeline for one CVE: NVD lookup, LLM hypothesis generation, source grounding (downloading the real affected package when identifiable), an ephemeral Docker lab, PoC execution against it, and a self-contained HTML report with the evidence. Expect this to take anywhere from under a minute to several minutes depending on the CVE and whether a Docker lab needs to build from scratch.</p>
  <p>Or start the web UI instead, for live log streaming and a point-and-click report viewer:</p>
  <pre><code>binoracle web</code></pre>
  <p>Opens on <code>http://localhost:8000</code> by default.</p>

  <h2 id="next-steps">Next steps</h2>
  <ul>
    <li><a href="index.html#cli-reference">CLI Reference</a> (on the Home page): the full command set, grouped by category</li>
    <li><a href="architecture.html">Architecture</a>: how the pipeline is built, module by module</li>
    <li><a href="reference.html">Reference</a>: every <code>BINORACLE_*</code> environment variable</li>
    <li><a href="troubleshooting.html">Troubleshooting</a>: real issues found and fixed in this project's own history</li>
  </ul>

</main>
</div>"""
    return shell("Getting Started: bin0racle docs", "getting-started", body, lang_other=("ES", "getting-started-es.html"))


def getting_started_es_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("getting-started", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Primeros pasos</h1>
  <p class="page-lead">Requisitos, instalación y tu primera investigación de CVE: totalmente local, sin APIs de pago.</p>

  <h2 id="requirements">Requisitos</h2>
  <ul>
    <li>Python &ge;3.10</li>
    <li>Una instalación local de <a href="https://ollama.com" target="_blank" rel="noopener">Ollama</a> (bin0racle habla con él a través del endpoint compatible con OpenAI de Ollama, sin llamadas a LLM en la nube)</li>
    <li>Docker (para los laboratorios efímeros de verificación de CVEs y los sandboxes de análisis de binarios)</li>
  </ul>

  <h2 id="install">Instalación</h2>
  <pre><code>git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt           # openai, requests, docker, Pillow, markdown, bs4
curl -fsSL https://ollama.com/install.sh | sh &amp;&amp; ollama pull qwen2.5-coder:7b

export BINORACLE_BACKEND=openai
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b</code></pre>
  <p><code>BINORACLE_BACKEND=openai</code> no contradice "totalmente local": Ollama sirve una API compatible con OpenAI en <code>127.0.0.1:11434</code>, y el cliente LLM de bin0racle habla ese formato de protocolo. Ninguna petición sale de la máquina.</p>
  <p><code>Pillow</code> es necesario para la generación de capturas de pantalla (terminal y HTTP) en los informes HTML. Está incluido en <code>requirements.txt</code>.</p>

  <h2 id="verify-setup">Verifica la instalación</h2>
  <pre><code>binoracle doctor</code></pre>
  <p>Muestra la disponibilidad de Ollama/el backend LLM configurado, Docker, y paquetes de análisis opcionales (p. ej. el paquete <code>cvss</code> para puntuación CVSS 4.0), una comprobación rápida antes de ejecutar algo real.</p>

  <h2 id="first-run">Tu primera investigación de CVE</h2>
  <pre><code>binoracle investigate CVE-2024-1071 --html report.html</code></pre>
  <p>Esto ejecuta el pipeline autónomo completo para un CVE: consulta a NVD, generación de hipótesis por LLM, grounding en el código fuente (descargando el paquete afectado real cuando es identificable), un laboratorio Docker efímero, ejecución del PoC contra él, e informe HTML autocontenido con la evidencia. Puede tardar desde menos de un minuto hasta varios minutos según el CVE y si el laboratorio Docker necesita construirse desde cero.</p>
  <p>O arranca la interfaz web en su lugar, con streaming de logs en vivo y un visor de informes point-and-click:</p>
  <pre><code>binoracle web</code></pre>
  <p>Se abre en <code>http://localhost:8000</code> por defecto.</p>

  <h2 id="next-steps">Siguientes pasos</h2>
  <ul>
    <li><a href="index-es.html#referencia-comandos">Referencia CLI</a> (en la página de Inicio): el conjunto completo de comandos, agrupados por categoría</li>
    <li><a href="architecture-es.html">Arquitectura</a>: cómo está construido el pipeline, módulo a módulo</li>
    <li><a href="reference-es.html">Referencia</a>: todas las variables de entorno <code>BINORACLE_*</code></li>
    <li><a href="troubleshooting-es.html">Solución de problemas</a>: problemas reales encontrados y arreglados en la propia historia de este proyecto</li>
  </ul>

</main>
</div>"""
    return shell("Primeros Pasos: documentación bin0racle", "getting-started", body, lang_other=("EN", "getting-started.html"))


# ---------------------------------------------------------------------------
# Reference page: environment variables
# ---------------------------------------------------------------------------
def reference_page():
    def row(name, desc):
        return f'<tr><td><code>{name}</code></td><td>{desc}</td></tr>'

    llm_rows = "\n".join([
        row("BINORACLE_BACKEND", "LLM backend: <code>ollama</code> (default) or <code>openai</code>-compatible endpoint"),
        row("BINORACLE_BASE_URL", "Base URL for the OpenAI-compatible endpoint (e.g. Ollama's <code>http://127.0.0.1:11434/v1</code>)"),
        row("BINORACLE_MODEL", "Model name/tag to use for the main LLM"),
        row("BINORACLE_FAST_MODEL", "Optional smaller model for tiered inference (e.g. <code>qwen2.5-coder:1.5b</code>)"),
        row("BINORACLE_ESCALATION_MODEL", "Optional bigger/slower model used only for the Stage 5b LLM re-hypothesis retry, and only when that failure looks like a reasoning miss rather than infrastructure &mdash; see <a href=\"architecture.html#llm-escalation\">Model Escalation</a>"),
        row("BINORACLE_API_KEY", "API key, only relevant when pointed at a real OpenAI-compatible service"),
        row("BINORACLE_TEMPERATURE", "Sampling temperature (default: <code>0.1</code>)"),
        row("BINORACLE_JSON_MODE", "Set to <code>0</code> to disable JSON mode for a server that doesn't support it (default: on)"),
        row("BINORACLE_NATIVE_TOOLS", "Set to <code>1</code> to use native tool-calling instead of prompt-based tool use"),
        row("BINORACLE_LANG", "Report language: <code>es</code> (default) or <code>en</code>"),
        row("BINORACLE_OLLAMA_URL", "Override Ollama's own API URL directly"),
        row("BINORACLE_OLLAMA_RETRY_S", "Retry delay in seconds when Ollama isn't responding yet"),
        row("BINORACLE_LLM_RESERVED_GB", "RAM to reserve (not give to the model) when auto-sizing context"),
        row("BINORACLE_TOTAL_RAM_GB", "Override auto-detected total system RAM"),
    ])

    docker_rows = "\n".join([
        row("BINORACLE_LAB_HOST", "Override the host address Docker labs bind to"),
        row("BINORACLE_WP_IMAGE", "Override the default WordPress Docker image tag"),
        row("BINORACLE_FORCE_AMD64", "Set to <code>1</code> to force <code>--platform linux/amd64</code> builds (Apple Silicon compatibility for x86-only images)"),
        row("BINORACLE_DOCKER_BUILD_CA_CERT", "Path to a CA cert to inject into Docker builds (corporate proxy environments)"),
        row("BINORACLE_DOCKER_SETUP_ARGS", "Extra arguments appended to lab setup commands"),
        row("BINORACLE_MAX_CONTAINERS", "Intended cap on concurrent lab containers &mdash; read into <code>workflows/policy.py</code>'s <code>resource_limits()</code>, which nothing currently calls; has no effect yet"),
        row("BINORACLE_EXTRA_SOURCES", "Additional source directories to search when grounding a CVE in real code"),
        row("BINORACLE_SCOPE_FILE", "Path to a bug-bounty scope file (see <code>workflows/ywh_scope.py</code>)"),
    ])

    augmented_rows = "\n".join([
        row("BINORACLE_GHIDRA_URL", "URL of a running Ghidra/GhidraMCP server for decompilation (default: <code>http://127.0.0.1:8089</code>)"),
        row("BINORACLE_GHIDRA_AUTOSTART", "Set to <code>1</code> to let <code>binoracle audit</code> auto-start a local Ghidra server when the install, plugin, and JDK are all found"),
        row("BINORACLE_GHIDRA_INSTALL_DIR", "Path to the Ghidra install directory, for autostart"),
        row("BINORACLE_GHIDRA_JDK", "Path to a JDK 21+ home, for autostart (falls back to <code>JAVA_HOME</code>)"),
        row("BINORACLE_GHIDRA_PORT", "Port for an auto-started Ghidra server (default: <code>8089</code>)"),
        row("BINORACLE_DECAI", "Set to <code>1</code> to force-enable the <code>decai</code> (r2ai) decompiler oracle, or <code>0</code> to disable it (default: auto-enabled only when a local LLM is reachable)"),
        row("BINORACLE_DECAI_MODEL", "Model name <code>decai</code> uses for decompilation (defaults to the main configured model)"),
        row("BINORACLE_R2_DEEP", "Set to <code>1</code> for a slower, deeper radare2 static-analysis pass (helps on stripped binaries)"),
    ])

    budget_rows = "\n".join([
        row("BINORACLE_MAX_ATTEMPTS", "Intended cap on PoC attempts per error before giving up &mdash; read into <code>workflows/policy.py</code>'s <code>resource_limits()</code>, which nothing currently calls; has no effect yet (not to be confused with <code>BINORACLE_MAX_ITERS</code>/<code>_MAX_STRAT</code> below, which are wired up)"),
        row("BINORACLE_MAX_ITERS", "Max LLM reasoning iterations (enforced in <code>workflows/controller.py</code>)"),
        row("BINORACLE_MAX_STRAT", "Max distinct exploitation strategies tried (enforced in <code>workflows/controller.py</code>)"),
        row("BINORACLE_MAX_CHAIN_S", "Max seconds for a full CVE chain run"),
        row("BINORACLE_PHASE_TIMEOUT", "Intended per-phase timeout override &mdash; read into the same unused <code>resource_limits()</code>; has no effect yet"),
        row("BINORACLE_PARALLEL", "Default parallelism for batch operations"),
        row("BINORACLE_GADGET_BUDGET", "Time budget for ROP gadget search"),
        row("BINORACLE_ANGR_BUDGET", "Time budget for angr symbolic execution"),
        row("BINORACLE_ANGR_REACH", "Reachability-check specific angr budget"),
        row("BINORACLE_DECOMP_MAX", "Max functions to decompile in one pass"),
        row("BINORACLE_DECOMP_FN", "Force decompilation of a specific function name"),
        row("BINORACLE_MAX_FILES", "Intended cap on files read when grounding in a source tree &mdash; read into the same unused <code>resource_limits()</code>; has no effect yet"),
        row("BINORACLE_MAX_ARTIFACT_BYTES", "Max size for a single analysed artifact"),
        row("BINORACLE_MAX_LOG_BYTES", "Intended cap on captured log size per lab &mdash; read into the same unused <code>resource_limits()</code>; has no effect yet"),
        row("BINORACLE_MAX_CONTEXT_CHARS", "Max characters of context sent to the LLM in one call"),
        row("BINORACLE_MAX_TOOL_CHARS", "Max characters in a single tool-call result"),
        row("BINORACLE_MAX_STEPS", "Max steps in an agentic loop"),
    ])

    rag_rows = "\n".join([
        row("BINORACLE_RAG_AUTO", "Auto-enable the RAG layers best suited to the local setup"),
        row("BINORACLE_RAG_EMBED", "Set to <code>1</code> to enable semantic embeddings (model via <code>BINORACLE_EMBED_MODEL</code>)"),
        row("BINORACLE_RAG_EXPAND", "Set to <code>1</code> to enable LLM query expansion"),
        row("BINORACLE_RAG_RERANK", "Set to <code>1</code> to enable LLM reranking of candidates"),
        row("BINORACLE_RAG_FULL", "Set to <code>1</code> to enable all three opt-in RAG layers at once"),
        row("BINORACLE_RAG_LLM_MODEL", "Override which model the RAG expansion/rerank steps use"),
        row("BINORACLE_EMBED_MODEL", "Embedding model name (default: <code>nomic-embed-text</code>)"),
        row("BINORACLE_EMBED_MAXCHARS", "Max characters per chunk sent for embedding"),
        row("BINORACLE_LESSONS_DECAY_DAYS", "How long learned lessons stay weighted in retrieval"),
    ])

    reporting_rows = "\n".join([
        row("BINORACLE_REPORTS_DIR", "Output directory for generated reports"),
        row("BINORACLE_CACHE_DIR", "Cache directory (embeddings, investigation cache)"),
        row("BINORACLE_CONFIG_DIR", "Config directory override"),
        row("BINORACLE_STATE_DIR", "State directory override"),
        row("BINORACLE_CORPUS", "Path to the practice binary corpus"),
        row("BINORACLE_GITHUB_ISSUES", "Set to <code>0</code>/<code>false</code>/<code>no</code> to disable auto-filing GitHub issues for findings (on by default)"),
        row("BINORACLE_WEBHOOK_URL", "POST JSON notifications to this URL when a finding is confirmed"),
        row("BINORACLE_TELEGRAM_TOKEN", "Telegram bot token for the CVE-feed watch command"),
        row("BINORACLE_TELEGRAM_CHAT_ID", "Telegram chat ID to post to"),
        row("BINORACLE_SUBMIT", "Opt-in gate (<code>1</code>) for actually submitting a writeup to the YesWeHack API, off by default"),
        row("BINORACLE_YWH_API_BASE", "YesWeHack API base URL override"),
        row("BINORACLE_YWH_PROGRAM_SLUG", "YesWeHack program slug to submit against"),
        row("BINORACLE_YWH_TOKEN", "YesWeHack API token"),
    ])

    misc_rows = "\n".join([
        row("BINORACLE_NO_CACHE", "Disable the investigation cache globally"),
        row("BINORACLE_FORCE_COLOR", "Force ANSI color output even when not attached to a TTY"),
        row("BINORACLE_FUZZ", "Enable fuzzing-related code paths"),
        row("BINORACLE_DIFFTEST", "Internal flag for differential testing"),
        row("BINORACLE_SSRF_LISTENER", "Override the SSRF callback listener address"),
        row("BINORACLE_SSRF_ESCALATE", "Enable SSRF impact-escalation probing"),
        row("BINORACLE_TIMEOUT", "General-purpose timeout override"),
    ])

    body = f"""
<div class="doc-layout">
{wiki_sidebar("reference", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Reference</h1>
  <p class="page-lead">Every <code>BINORACLE_*</code> environment variable, grouped by purpose. All configuration is via environment variables: no config file is required.</p>
  <p>For CLI commands and flags, see the <a href="index.html#cli-reference">CLI Reference</a> on the Home page.</p>

  <h2 id="llm-backend">LLM Backend</h2>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Effect</th></tr></thead><tbody>
{llm_rows}
  </tbody></table></div>

  <h2 id="docker-lab">Docker / Lab</h2>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Effect</th></tr></thead><tbody>
{docker_rows}
  </tbody></table></div>

  <h2 id="augmented">Augmented Reversing (Ghidra / decai / r2)</h2>
  <p>These configure the optional, caller-installed tools <code>binoracle doctor</code> reports under "augmented reversing chain": none is required; each oracle degrades gracefully when its tool isn't found.</p>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Effect</th></tr></thead><tbody>
{augmented_rows}
  </tbody></table></div>

  <h2 id="budgets">Budgets &amp; Limits</h2>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Effect</th></tr></thead><tbody>
{budget_rows}
  </tbody></table></div>

  <h2 id="rag">RAG (Knowledge Base)</h2>
  <p>See <a href="architecture.html#rag-layer">Architecture: Knowledge Base (RAG)</a> for how these interact.</p>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Effect</th></tr></thead><tbody>
{rag_rows}
  </tbody></table></div>

  <h2 id="reporting">Reporting &amp; Submission</h2>
  <p>The YesWeHack submission variables gate an opt-in integration (<code>workflows/ywh_writeup.py</code>, <code>workflows/ywh_scope.py</code>): nothing is ever submitted anywhere unless <code>BINORACLE_SUBMIT=1</code> is set explicitly.</p>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Effect</th></tr></thead><tbody>
{reporting_rows}
  </tbody></table></div>

  <h2 id="misc">Misc / System</h2>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Effect</th></tr></thead><tbody>
{misc_rows}
  </tbody></table></div>

</main>
</div>"""
    return shell("Reference: bin0racle docs", "reference", body, lang_other=("ES", "reference-es.html"))


def reference_es_page():
    def row(name, desc):
        return f'<tr><td><code>{name}</code></td><td>{desc}</td></tr>'

    llm_rows = "\n".join([
        row("BINORACLE_BACKEND", "Backend LLM: <code>ollama</code> (por defecto) o endpoint compatible con <code>openai</code>"),
        row("BINORACLE_BASE_URL", "URL base para el endpoint compatible con OpenAI (p. ej. <code>http://127.0.0.1:11434/v1</code> de Ollama)"),
        row("BINORACLE_MODEL", "Nombre/tag del modelo a usar como LLM principal"),
        row("BINORACLE_FAST_MODEL", "Modelo más pequeño opcional para inferencia por niveles (p. ej. <code>qwen2.5-coder:1.5b</code>)"),
        row("BINORACLE_ESCALATION_MODEL", "Modelo más grande y lento, opcional, usado solo en el reintento de re-hipótesis del LLM de la Stage 5b, y solo cuando ese fallo parece de razonamiento y no de infraestructura &mdash; ver <a href=\"architecture-es.html#llm-escalation\">Escalada de modelo</a>"),
        row("BINORACLE_API_KEY", "Clave de API, solo relevante al apuntar a un servicio real compatible con OpenAI"),
        row("BINORACLE_TEMPERATURE", "Temperatura de muestreo (por defecto: <code>0.1</code>)"),
        row("BINORACLE_JSON_MODE", "Pon <code>0</code> para desactivar el modo JSON en un servidor que no lo soporte (por defecto: activo)"),
        row("BINORACLE_NATIVE_TOOLS", "Pon <code>1</code> para usar tool-calling nativo en vez de uso de herramientas basado en prompt"),
        row("BINORACLE_LANG", "Idioma de los informes: <code>es</code> (por defecto) o <code>en</code>"),
        row("BINORACLE_OLLAMA_URL", "Sobrescribe directamente la URL de la propia API de Ollama"),
        row("BINORACLE_OLLAMA_RETRY_S", "Retraso de reintento en segundos cuando Ollama aún no responde"),
        row("BINORACLE_LLM_RESERVED_GB", "RAM a reservar (no dar al modelo) al dimensionar el contexto automáticamente"),
        row("BINORACLE_TOTAL_RAM_GB", "Sobrescribe la RAM total del sistema detectada automáticamente"),
    ])

    docker_rows = "\n".join([
        row("BINORACLE_LAB_HOST", "Sobrescribe la dirección de host a la que se enlazan los laboratorios Docker"),
        row("BINORACLE_WP_IMAGE", "Sobrescribe el tag de imagen Docker de WordPress por defecto"),
        row("BINORACLE_FORCE_AMD64", "Pon <code>1</code> para forzar builds con <code>--platform linux/amd64</code> (compatibilidad en Apple Silicon para imágenes solo x86)"),
        row("BINORACLE_DOCKER_BUILD_CA_CERT", "Ruta a un certificado CA para inyectar en los builds de Docker (entornos con proxy corporativo)"),
        row("BINORACLE_DOCKER_SETUP_ARGS", "Argumentos extra añadidos a los comandos de configuración del laboratorio"),
        row("BINORACLE_MAX_CONTAINERS", "Tope previsto de contenedores de laboratorio concurrentes &mdash; se lee en <code>resource_limits()</code> de <code>workflows/policy.py</code>, función que nada invoca actualmente; no tiene efecto todavía"),
        row("BINORACLE_EXTRA_SOURCES", "Directorios de fuente adicionales a buscar al fundamentar un CVE en código real"),
        row("BINORACLE_SCOPE_FILE", "Ruta a un fichero de scope de bug-bounty (ver <code>workflows/ywh_scope.py</code>)"),
    ])

    augmented_rows = "\n".join([
        row("BINORACLE_GHIDRA_URL", "URL de un servidor Ghidra/GhidraMCP en marcha para decompilación (por defecto: <code>http://127.0.0.1:8089</code>)"),
        row("BINORACLE_GHIDRA_AUTOSTART", "Pon <code>1</code> para que <code>binoracle audit</code> arranque solo un servidor Ghidra local cuando encuentre la instalación, el plugin y el JDK"),
        row("BINORACLE_GHIDRA_INSTALL_DIR", "Ruta al directorio de instalación de Ghidra, para el auto-arranque"),
        row("BINORACLE_GHIDRA_JDK", "Ruta a un JDK 21+ home, para el auto-arranque (si no, usa <code>JAVA_HOME</code>)"),
        row("BINORACLE_GHIDRA_PORT", "Puerto para un servidor Ghidra auto-arrancado (por defecto: <code>8089</code>)"),
        row("BINORACLE_DECAI", "Pon <code>1</code> para forzar el oráculo decompilador <code>decai</code> (r2ai), o <code>0</code> para desactivarlo (por defecto: activado solo si hay un LLM local accesible)"),
        row("BINORACLE_DECAI_MODEL", "Nombre del modelo que usa <code>decai</code> para decompilar (por defecto, el modelo principal configurado)"),
        row("BINORACLE_R2_DEEP", "Pon <code>1</code> para un análisis estático con radare2 más lento y profundo (ayuda en binarios stripped)"),
    ])

    budget_rows = "\n".join([
        row("BINORACLE_MAX_ATTEMPTS", "Tope previsto de intentos de PoC por error antes de rendirse &mdash; se lee en <code>resource_limits()</code> de <code>workflows/policy.py</code>, función que nada invoca actualmente; no tiene efecto todavía (no confundir con <code>BINORACLE_MAX_ITERS</code>/<code>_MAX_STRAT</code> de abajo, que sí están conectados)"),
        row("BINORACLE_MAX_ITERS", "Máximo de iteraciones de razonamiento del LLM (aplicado en <code>workflows/controller.py</code>)"),
        row("BINORACLE_MAX_STRAT", "Máximo de estrategias de explotación distintas probadas (aplicado en <code>workflows/controller.py</code>)"),
        row("BINORACLE_MAX_CHAIN_S", "Máximo de segundos para una ejecución completa de cadena de CVEs"),
        row("BINORACLE_PHASE_TIMEOUT", "Sobrescritura prevista del timeout por fase &mdash; se lee en el mismo <code>resource_limits()</code> sin usar; no tiene efecto todavía"),
        row("BINORACLE_PARALLEL", "Paralelismo por defecto para operaciones por lotes"),
        row("BINORACLE_GADGET_BUDGET", "Presupuesto de tiempo para la búsqueda de gadgets ROP"),
        row("BINORACLE_ANGR_BUDGET", "Presupuesto de tiempo para ejecución simbólica con angr"),
        row("BINORACLE_ANGR_REACH", "Presupuesto de angr específico para el chequeo de alcanzabilidad"),
        row("BINORACLE_DECOMP_MAX", "Máximo de funciones a decompilar en una pasada"),
        row("BINORACLE_DECOMP_FN", "Fuerza la decompilación de una función concreta"),
        row("BINORACLE_MAX_FILES", "Tope previsto de ficheros a leer al fundamentar en un árbol de fuentes &mdash; se lee en el mismo <code>resource_limits()</code> sin usar; no tiene efecto todavía"),
        row("BINORACLE_MAX_ARTIFACT_BYTES", "Tamaño máximo para un único artefacto analizado"),
        row("BINORACLE_MAX_LOG_BYTES", "Tope previsto de tamaño de log capturado por laboratorio &mdash; se lee en el mismo <code>resource_limits()</code> sin usar; no tiene efecto todavía"),
        row("BINORACLE_MAX_CONTEXT_CHARS", "Máximo de caracteres de contexto enviados al LLM en una llamada"),
        row("BINORACLE_MAX_TOOL_CHARS", "Máximo de caracteres en el resultado de una sola llamada a herramienta"),
        row("BINORACLE_MAX_STEPS", "Máximo de pasos en un bucle agéntico"),
    ])

    rag_rows = "\n".join([
        row("BINORACLE_RAG_AUTO", "Activa automáticamente las capas RAG más adecuadas para la instalación local"),
        row("BINORACLE_RAG_EMBED", "Pon <code>1</code> para activar embeddings semánticos (modelo vía <code>BINORACLE_EMBED_MODEL</code>)"),
        row("BINORACLE_RAG_EXPAND", "Pon <code>1</code> para activar la expansión de consulta por LLM"),
        row("BINORACLE_RAG_RERANK", "Pon <code>1</code> para activar el rerank de candidatos por LLM"),
        row("BINORACLE_RAG_FULL", "Pon <code>1</code> para activar las tres capas RAG opcionales a la vez"),
        row("BINORACLE_RAG_LLM_MODEL", "Sobrescribe qué modelo usan los pasos de expansión/rerank del RAG"),
        row("BINORACLE_EMBED_MODEL", "Nombre del modelo de embeddings (por defecto: <code>nomic-embed-text</code>)"),
        row("BINORACLE_EMBED_MAXCHARS", "Máximo de caracteres por fragmento enviado a embeber"),
        row("BINORACLE_LESSONS_DECAY_DAYS", "Cuánto tiempo mantienen peso en la recuperación las lecciones aprendidas"),
    ])

    reporting_rows = "\n".join([
        row("BINORACLE_REPORTS_DIR", "Directorio de salida para los informes generados"),
        row("BINORACLE_CACHE_DIR", "Directorio de caché (embeddings, caché de investigaciones)"),
        row("BINORACLE_CONFIG_DIR", "Sobrescribe el directorio de configuración"),
        row("BINORACLE_STATE_DIR", "Sobrescribe el directorio de estado"),
        row("BINORACLE_CORPUS", "Ruta al corpus de binarios de práctica"),
        row("BINORACLE_GITHUB_ISSUES", "Pon <code>0</code>/<code>false</code>/<code>no</code> para desactivar la creación automática de issues en GitHub para hallazgos (activo por defecto)"),
        row("BINORACLE_WEBHOOK_URL", "Envía notificaciones JSON por POST a esta URL cuando se confirma un hallazgo"),
        row("BINORACLE_TELEGRAM_TOKEN", "Token del bot de Telegram para el comando de vigilancia del feed de CVEs"),
        row("BINORACLE_TELEGRAM_CHAT_ID", "ID del chat de Telegram al que publicar"),
        row("BINORACLE_SUBMIT", "Puerta opt-in (<code>1</code>) para enviar realmente un writeup a la API de YesWeHack, desactivado por defecto"),
        row("BINORACLE_YWH_API_BASE", "Sobrescribe la URL base de la API de YesWeHack"),
        row("BINORACLE_YWH_PROGRAM_SLUG", "Slug del programa de YesWeHack contra el que enviar"),
        row("BINORACLE_YWH_TOKEN", "Token de la API de YesWeHack"),
    ])

    misc_rows = "\n".join([
        row("BINORACLE_NO_CACHE", "Desactiva la caché de investigaciones globalmente"),
        row("BINORACLE_FORCE_COLOR", "Fuerza salida en color ANSI incluso sin estar conectado a una TTY"),
        row("BINORACLE_FUZZ", "Activa rutas de código relacionadas con fuzzing"),
        row("BINORACLE_DIFFTEST", "Flag interno para pruebas diferenciales"),
        row("BINORACLE_SSRF_LISTENER", "Sobrescribe la dirección del listener de callback para SSRF"),
        row("BINORACLE_SSRF_ESCALATE", "Activa el sondeo de escalada de impacto SSRF"),
        row("BINORACLE_TIMEOUT", "Sobrescribe el timeout de propósito general"),
    ])

    body = f"""
<div class="doc-layout">
{wiki_sidebar("reference", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Referencia</h1>
  <p class="page-lead">Todas las variables de entorno <code>BINORACLE_*</code>, agrupadas por propósito. Toda la configuración se hace vía variables de entorno: no se requiere fichero de configuración.</p>
  <p>Para comandos y flags del CLI, ver la <a href="index-es.html#referencia-comandos">Referencia CLI</a> en la página de Inicio.</p>

  <h2 id="llm-backend">Backend LLM</h2>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Efecto</th></tr></thead><tbody>
{llm_rows}
  </tbody></table></div>

  <h2 id="docker-lab">Docker / Laboratorio</h2>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Efecto</th></tr></thead><tbody>
{docker_rows}
  </tbody></table></div>

  <h2 id="augmented">Reversing Aumentado (Ghidra / decai / r2)</h2>
  <p>Estas configuran las herramientas opcionales, instaladas por quien llama, que <code>binoracle doctor</code> reporta bajo la "cadena de reversing aumentada": ninguna es obligatoria; cada oráculo degrada con elegancia cuando no encuentra su herramienta.</p>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Efecto</th></tr></thead><tbody>
{augmented_rows}
  </tbody></table></div>

  <h2 id="budgets">Presupuestos y límites</h2>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Efecto</th></tr></thead><tbody>
{budget_rows}
  </tbody></table></div>

  <h2 id="rag">RAG (Base de Conocimiento)</h2>
  <p>Ver <a href="architecture-es.html#rag-layer">Arquitectura: Base de conocimiento (RAG)</a> para cómo interactúan.</p>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Efecto</th></tr></thead><tbody>
{rag_rows}
  </tbody></table></div>

  <h2 id="reporting">Informes y envío</h2>
  <p>Las variables de envío a YesWeHack controlan una integración opt-in (<code>workflows/ywh_writeup.py</code>, <code>workflows/ywh_scope.py</code>): nunca se envía nada a ningún sitio salvo que se ponga explícitamente <code>BINORACLE_SUBMIT=1</code>.</p>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Efecto</th></tr></thead><tbody>
{reporting_rows}
  </tbody></table></div>

  <h2 id="misc">Misc / Sistema</h2>
  <div class="table-wrap"><table><thead><tr><th>Variable</th><th>Efecto</th></tr></thead><tbody>
{misc_rows}
  </tbody></table></div>

</main>
</div>"""
    return shell("Referencia: documentación bin0racle", "reference", body, lang_other=("EN", "reference.html"))


# ---------------------------------------------------------------------------
# Deployment page
# ---------------------------------------------------------------------------
def deployment_page():
    deploy_svg = """<svg viewBox="0 0 900 460" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-height:460px;font-family:system-ui,sans-serif">
  <defs>
    <marker id="darr" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
      <path d="M0,0 L0,6 L8,3 z" fill="#58a6ff"/>
    </marker>
  </defs>
  <rect x="20" y="20" width="400" height="300" rx="12" fill="#0d1420" stroke="#58a6ff" stroke-width="1.5"/>
  <text x="40" y="44" fill="#58a6ff" font-size="12" font-weight="700">YOUR MACHINE (local, no hosted service)</text>
  <rect x="40" y="60" width="155" height="55" rx="8" fill="#1f6feb" stroke="#58a6ff"/>
  <text x="117" y="83" text-anchor="middle" fill="#fff" font-size="12" font-weight="700">bin0racle CLI</text>
  <text x="117" y="100" text-anchor="middle" fill="#b3d4ff" font-size="9">one-off process</text>
  <rect x="225" y="60" width="175" height="55" rx="8" fill="#0d2847" stroke="#3fb950"/>
  <text x="312" y="83" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="700">binoracle web</text>
  <text x="312" y="100" text-anchor="middle" fill="#8b949e" font-size="9">optional, localhost:8000</text>
  <rect x="40" y="140" width="175" height="55" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="127" y="163" text-anchor="middle" fill="#8b949e" font-size="12" font-weight="700">Ollama</text>
  <text x="127" y="180" text-anchor="middle" fill="#8b949e" font-size="9">local Qwen LLM</text>
  <rect x="225" y="140" width="175" height="55" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="312" y="163" text-anchor="middle" fill="#8b949e" font-size="12" font-weight="700">Docker Engine</text>
  <text x="312" y="180" text-anchor="middle" fill="#8b949e" font-size="9">ephemeral per-investigation labs</text>
  <rect x="40" y="220" width="360" height="55" rx="8" fill="#0a1628" stroke="#d29922" stroke-dasharray="5,3"/>
  <text x="220" y="243" text-anchor="middle" fill="#d29922" font-size="12" font-weight="700">Local filesystem</text>
  <text x="220" y="260" text-anchor="middle" fill="#8b949e" font-size="9">~/.cache/binoracle · ~/.binoracle · HTML/PDF reports — never leaves the machine</text>
  <text x="220" y="300" text-anchor="middle" fill="#8b949e" font-size="9.5">No production/cloud deployment exists for the engine itself.</text>
  <rect x="460" y="20" width="420" height="300" rx="12" fill="#0d1420" stroke="#bc8cff" stroke-width="1.5"/>
  <text x="480" y="44" fill="#bc8cff" font-size="12" font-weight="700">GITHUB (project's own CI/CD, not bin0racle's runtime)</text>
  <rect x="480" y="60" width="170" height="55" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="565" y="83" text-anchor="middle" fill="#bc8cff" font-size="12" font-weight="700">ci.yml</text>
  <text x="565" y="100" text-anchor="middle" fill="#8b949e" font-size="9">on push / PR to binoracle/** tests/**</text>
  <rect x="670" y="60" width="190" height="55" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="765" y="83" text-anchor="middle" fill="#bc8cff" font-size="12" font-weight="700">pages.yml</text>
  <text x="765" y="100" text-anchor="middle" fill="#8b949e" font-size="9">on push to docs/site/** · build_site.py</text>
  <rect x="480" y="140" width="170" height="90" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="565" y="163" text-anchor="middle" fill="#8b949e" font-size="11" font-weight="700">Runner installs</text>
  <text x="565" y="180" text-anchor="middle" fill="#8b949e" font-size="9">radare2, gdb,</text>
  <text x="565" y="194" text-anchor="middle" fill="#8b949e" font-size="9">wine, gcc-mingw-w64,</text>
  <text x="565" y="208" text-anchor="middle" fill="#8b949e" font-size="9">pip extras (pwn/symbolic/frida)</text>
  <rect x="670" y="140" width="190" height="90" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="765" y="163" text-anchor="middle" fill="#8b949e" font-size="11" font-weight="700">Build step</text>
  <text x="765" y="180" text-anchor="middle" fill="#8b949e" font-size="9">python3 docs/build_site.py</text>
  <text x="765" y="194" text-anchor="middle" fill="#8b949e" font-size="9">regenerates every page</text>
  <text x="765" y="208" text-anchor="middle" fill="#8b949e" font-size="9">from the Python source</text>
  <rect x="565" y="255" width="210" height="50" rx="8" fill="#1f6feb" stroke="#58a6ff"/>
  <text x="670" y="277" text-anchor="middle" fill="#fff" font-size="12" font-weight="700">GitHub Pages</text>
  <text x="670" y="293" text-anchor="middle" fill="#b3d4ff" font-size="9">this site, the docs you're reading now</text>
  <line x1="195" y1="87" x2="223" y2="87" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#darr)"/>
  <line x1="117" y1="115" x2="127" y2="138" stroke="#30363d" stroke-width="1.5" marker-end="url(#darr)"/>
  <line x1="312" y1="115" x2="312" y2="138" stroke="#30363d" stroke-width="1.5" stroke-dasharray="5,2" marker-end="url(#darr)"/>
  <line x1="127" y1="195" x2="180" y2="218" stroke="#d29922" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#darr)"/>
  <line x1="312" y1="195" x2="260" y2="218" stroke="#d29922" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#darr)"/>
  <line x1="565" y1="115" x2="565" y2="138" stroke="#bc8cff" stroke-width="1.5" marker-end="url(#darr)"/>
  <line x1="765" y1="115" x2="765" y2="138" stroke="#bc8cff" stroke-width="1.5" marker-end="url(#darr)"/>
  <line x1="765" y1="230" x2="700" y2="253" stroke="#3fb950" stroke-width="1.5" marker-end="url(#darr)"/>
  <text x="450" y="345" text-anchor="middle" fill="#30363d" font-size="40" font-weight="700">×</text>
  <text x="450" y="375" text-anchor="middle" fill="#8b949e" font-size="10.5">No arrow connects these two boxes on purpose:</text>
  <text x="450" y="392" text-anchor="middle" fill="#8b949e" font-size="10.5">running bin0racle never talks to GitHub, and GitHub's pipelines never run bin0racle against a live target.</text>
</svg>"""

    body = f"""
<div class="doc-layout">
{wiki_sidebar("deployment", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Deployment &amp; Operation</h1>
  <p class="page-lead">bin0racle is a local CLI tool, not a hosted service: "deployment" here means running it on your own machine, plus the project's own CI and docs-publishing pipelines.</p>

  <div style="margin:1.5rem 0;border:1px solid var(--brd);border-radius:var(--r);overflow:hidden;padding:1.5rem;background:var(--surf)">
    {deploy_svg}
  </div>
  <p style="font-size:.82rem;color:var(--muted);text-align:center;margin-top:.25rem">Figure 1. The two independent deployment models: your own machine (where bin0racle actually runs) and this project's own GitHub CI/Pages pipelines (which never touch a live target).</p>

  <h2 id="local">Running Locally</h2>
  <p>Everything runs on the machine you invoke it from: the CLI process, the LLM calls (to a local Ollama instance), and the Docker labs it spins up per investigation. There is no server component to deploy except the optional web UI (<code>binoracle web</code>), which binds to <code>localhost:8000</code> by default and is meant for local or LAN use, not public exposure.</p>
  <p>Logging is to stdout/stderr by default; <code>BINORACLE_FORCE_COLOR</code> forces ANSI color when output isn't a TTY (useful when piping through another tool that still wants colored output).</p>

  <h2 id="ci">Continuous Integration</h2>
  <p><code>.github/workflows/ci.yml</code> runs the test suite on every push touching <code>binoracle/**</code>, <code>tests/**</code>, the CI file itself, or <code>pyproject.toml</code>/<code>setup.cfg</code>, on both direct pushes (any branch) and pull requests, plus a manual <code>workflow_dispatch</code> trigger. Docs-only changes skip it.</p>
  <p>The runner installs real system tools the test suite actually exercises dynamically, not just Python packages. Each was added after a concrete gap was found and confirmed live: <code>radare2</code>, <code>gdb</code> (heap double-free/UAF confirmation oracles gate on <code>shutil.which("gdb")</code>), <code>wine</code> (PE ret2win verification), and <code>gcc-mingw-w64-x86-64</code> (building the Windows practice sample with the same toolchain used in local verification, instead of silently falling back to a different one via Docker). The install step retries up to 3 times with backoff, then falls back to <code>apt-get install --fix-missing</code> if mirrors are still flaky.</p>
  <p>Python dependencies: <code>pip install -e ".[elf,dev,web,pwn,symbolic,frida]" r2pipe cvss olefile</code>. The optional extras matter because several oracles (pwntools-based exploit chains, angr symbolic execution, Frida dynamic instrumentation) import-guard themselves and silently skip their own tests when the package isn't installed.</p>
  <p>pytest is configured with a 300-second per-test timeout (<code>pytest-timeout</code>, thread-based rather than signal-based, this codebase spawns real subprocesses and threads of its own, like Docker and r2, which a signal-based watchdog can't reliably interrupt mid-syscall) after a real incident where a hung test ran for 4+ hours with no safety net.</p>

  <h2 id="pages">GitHub Pages Deploy</h2>
  <p><code>.github/workflows/pages.yml</code> triggers on pushes to <code>main</code>/<code>master</code> that touch <code>docs/site/**</code>, <code>docs/build_site.py</code>, or <code>README.md</code>, plus manual <code>workflow_dispatch</code>. It:</p>
  <ol>
    <li>Installs the docs build dependency (<code>requirements-docs.txt</code>, just the <code>markdown</code> package)</li>
    <li>Runs <code>python3 docs/build_site.py</code> itself, regenerating every page under <code>docs/site/</code> from the Python source</li>
    <li>Uploads <code>docs/site</code> as a Pages artifact and deploys it</li>
  </ol>
  <p>So the live site is always rebuilt fresh from <code>docs/build_site.py</code> on every qualifying push. There's no separate reports-gallery script or manual copy step. To preview a change before pushing, run <code>docs/build_site.py</code> locally with a Python that has <code>markdown</code> installed (plain <code>python3</code> often lacks it; use whichever interpreter has <code>requirements-docs.txt</code> installed) and check the regenerated files under <code>docs/site/</code>.</p>

</main>
</div>"""
    return shell("Deployment: bin0racle docs", "deployment", body, lang_other=("ES", "deployment-es.html"))


def deployment_es_page():
    deploy_svg = """<svg viewBox="0 0 900 460" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-height:460px;font-family:system-ui,sans-serif">
  <defs>
    <marker id="darres" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
      <path d="M0,0 L0,6 L8,3 z" fill="#58a6ff"/>
    </marker>
  </defs>
  <rect x="20" y="20" width="400" height="300" rx="12" fill="#0d1420" stroke="#58a6ff" stroke-width="1.5"/>
  <text x="40" y="44" fill="#58a6ff" font-size="12" font-weight="700">TU MÁQUINA (local, sin servicio alojado)</text>
  <rect x="40" y="60" width="155" height="55" rx="8" fill="#1f6feb" stroke="#58a6ff"/>
  <text x="117" y="83" text-anchor="middle" fill="#fff" font-size="12" font-weight="700">CLI bin0racle</text>
  <text x="117" y="100" text-anchor="middle" fill="#b3d4ff" font-size="9">proceso puntual</text>
  <rect x="225" y="60" width="175" height="55" rx="8" fill="#0d2847" stroke="#3fb950"/>
  <text x="312" y="83" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="700">binoracle web</text>
  <text x="312" y="100" text-anchor="middle" fill="#8b949e" font-size="9">opcional, localhost:8000</text>
  <rect x="40" y="140" width="175" height="55" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="127" y="163" text-anchor="middle" fill="#8b949e" font-size="12" font-weight="700">Ollama</text>
  <text x="127" y="180" text-anchor="middle" fill="#8b949e" font-size="9">LLM Qwen local</text>
  <rect x="225" y="140" width="175" height="55" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="312" y="163" text-anchor="middle" fill="#8b949e" font-size="12" font-weight="700">Docker Engine</text>
  <text x="312" y="180" text-anchor="middle" fill="#8b949e" font-size="9">laboratorios efímeros por investigación</text>
  <rect x="40" y="220" width="360" height="55" rx="8" fill="#0a1628" stroke="#d29922" stroke-dasharray="5,3"/>
  <text x="220" y="243" text-anchor="middle" fill="#d29922" font-size="12" font-weight="700">Sistema de archivos local</text>
  <text x="220" y="260" text-anchor="middle" fill="#8b949e" font-size="9">~/.cache/binoracle · ~/.binoracle · informes HTML/PDF — nunca sale de la máquina</text>
  <text x="220" y="300" text-anchor="middle" fill="#8b949e" font-size="9.5">No existe ningún despliegue en producción/nube para el propio motor.</text>
  <rect x="460" y="20" width="420" height="300" rx="12" fill="#0d1420" stroke="#bc8cff" stroke-width="1.5"/>
  <text x="480" y="44" fill="#bc8cff" font-size="12" font-weight="700">GITHUB (CI/CD propio del proyecto, no el runtime de bin0racle)</text>
  <rect x="480" y="60" width="170" height="55" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="565" y="83" text-anchor="middle" fill="#bc8cff" font-size="12" font-weight="700">ci.yml</text>
  <text x="565" y="100" text-anchor="middle" fill="#8b949e" font-size="9">en push/PR a binoracle/** tests/**</text>
  <rect x="670" y="60" width="190" height="55" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="765" y="83" text-anchor="middle" fill="#bc8cff" font-size="12" font-weight="700">pages.yml</text>
  <text x="765" y="100" text-anchor="middle" fill="#8b949e" font-size="9">en push a docs/site/** · build_site.py</text>
  <rect x="480" y="140" width="170" height="90" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="565" y="163" text-anchor="middle" fill="#8b949e" font-size="11" font-weight="700">El runner instala</text>
  <text x="565" y="180" text-anchor="middle" fill="#8b949e" font-size="9">radare2, gdb,</text>
  <text x="565" y="194" text-anchor="middle" fill="#8b949e" font-size="9">wine, gcc-mingw-w64,</text>
  <text x="565" y="208" text-anchor="middle" fill="#8b949e" font-size="9">extras pip (pwn/symbolic/frida)</text>
  <rect x="670" y="140" width="190" height="90" rx="8" fill="#0a1628" stroke="#30363d" stroke-dasharray="5,3"/>
  <text x="765" y="163" text-anchor="middle" fill="#8b949e" font-size="11" font-weight="700">Paso de build</text>
  <text x="765" y="180" text-anchor="middle" fill="#8b949e" font-size="9">python3 docs/build_site.py</text>
  <text x="765" y="194" text-anchor="middle" fill="#8b949e" font-size="9">regenera cada página</text>
  <text x="765" y="208" text-anchor="middle" fill="#8b949e" font-size="9">desde el fuente Python</text>
  <rect x="565" y="255" width="210" height="50" rx="8" fill="#1f6feb" stroke="#58a6ff"/>
  <text x="670" y="277" text-anchor="middle" fill="#fff" font-size="12" font-weight="700">GitHub Pages</text>
  <text x="670" y="293" text-anchor="middle" fill="#b3d4ff" font-size="9">este sitio, la doc que estás leyendo ahora</text>
  <line x1="195" y1="87" x2="223" y2="87" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#darres)"/>
  <line x1="117" y1="115" x2="127" y2="138" stroke="#30363d" stroke-width="1.5" marker-end="url(#darres)"/>
  <line x1="312" y1="115" x2="312" y2="138" stroke="#30363d" stroke-width="1.5" stroke-dasharray="5,2" marker-end="url(#darres)"/>
  <line x1="127" y1="195" x2="180" y2="218" stroke="#d29922" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#darres)"/>
  <line x1="312" y1="195" x2="260" y2="218" stroke="#d29922" stroke-width="1" stroke-dasharray="4,2" marker-end="url(#darres)"/>
  <line x1="565" y1="115" x2="565" y2="138" stroke="#bc8cff" stroke-width="1.5" marker-end="url(#darres)"/>
  <line x1="765" y1="115" x2="765" y2="138" stroke="#bc8cff" stroke-width="1.5" marker-end="url(#darres)"/>
  <line x1="765" y1="230" x2="700" y2="253" stroke="#3fb950" stroke-width="1.5" marker-end="url(#darres)"/>
  <text x="450" y="345" text-anchor="middle" fill="#30363d" font-size="40" font-weight="700">×</text>
  <text x="450" y="375" text-anchor="middle" fill="#8b949e" font-size="10.5">No hay flecha entre estas dos cajas a propósito:</text>
  <text x="450" y="392" text-anchor="middle" fill="#8b949e" font-size="10.5">ejecutar bin0racle nunca habla con GitHub, y los pipelines de GitHub nunca ejecutan bin0racle contra un objetivo real.</text>
</svg>"""

    body = f"""
<div class="doc-layout">
{wiki_sidebar("deployment", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Despliegue y operación</h1>
  <p class="page-lead">bin0racle es una herramienta CLI local, no un servicio alojado: "despliegue" aquí significa ejecutarlo en tu propia máquina, más los pipelines propios de CI y publicación de docs del proyecto.</p>

  <div style="margin:1.5rem 0;border:1px solid var(--brd);border-radius:var(--r);overflow:hidden;padding:1.5rem;background:var(--surf)">
    {deploy_svg}
  </div>
  <p style="font-size:.82rem;color:var(--muted);text-align:center;margin-top:.25rem">Figura 1. Los dos modelos de despliegue independientes: tu propia máquina (donde bin0racle realmente corre) y los pipelines propios de CI/Pages de GitHub de este proyecto (que nunca tocan un objetivo real).</p>

  <h2 id="local">Ejecución local</h2>
  <p>Todo corre en la máquina desde la que lo invocas: el proceso CLI, las llamadas al LLM (a una instancia local de Ollama), y los laboratorios Docker que levanta por cada investigación. No hay componente de servidor que desplegar salvo la interfaz web opcional (<code>binoracle web</code>), que se enlaza a <code>localhost:8000</code> por defecto y está pensada para uso local o de LAN, no exposición pública.</p>
  <p>El logging es a stdout/stderr por defecto; <code>BINORACLE_FORCE_COLOR</code> fuerza color ANSI cuando la salida no es una TTY (útil al canalizar a través de otra herramienta que aun así quiere salida con color).</p>

  <h2 id="ci">Integración continua</h2>
  <p><code>.github/workflows/ci.yml</code> ejecuta la suite de tests en cada push que toque <code>binoracle/**</code>, <code>tests/**</code>, el propio fichero de CI, o <code>pyproject.toml</code>/<code>setup.cfg</code>, tanto en pushes directos (cualquier rama) como en pull requests, más un disparador manual <code>workflow_dispatch</code>. Los cambios solo-docs se saltan esto.</p>
  <p>El runner instala herramientas de sistema reales que la suite de tests ejercita dinámicamente, no solo paquetes Python. Cada una se añadió tras encontrar y confirmar en vivo un hueco concreto: <code>radare2</code>, <code>gdb</code> (los oráculos de confirmación de double-free/UAF en heap se condicionan a <code>shutil.which("gdb")</code>), <code>wine</code> (verificación ret2win de PE), y <code>gcc-mingw-w64-x86-64</code> (compilar la muestra de práctica Windows con el mismo toolchain usado en verificación local, en vez de caer silenciosamente a uno distinto vía Docker). El paso de instalación reintenta hasta 3 veces con backoff, y luego cae a <code>apt-get install --fix-missing</code> si los mirrors siguen inestables.</p>
  <p>Dependencias Python: <code>pip install -e ".[elf,dev,web,pwn,symbolic,frida]" r2pipe cvss olefile</code>. Los extras opcionales importan porque varios oráculos (cadenas de exploit basadas en pwntools, ejecución simbólica con angr, instrumentación dinámica con Frida) se auto-protegen con import-guard y se saltan silenciosamente sus propios tests cuando el paquete no está instalado.</p>
  <p>pytest está configurado con un timeout de 300 segundos por test (<code>pytest-timeout</code>, basado en hilos en vez de señales, este código lanza subprocesos e hilos reales propios, como Docker y r2, que un watchdog basado en señales no puede interrumpir de forma fiable en mitad de una syscall) tras un incidente real donde un test colgado corrió más de 4 horas sin red de seguridad.</p>

  <h2 id="pages">Despliegue de GitHub Pages</h2>
  <p><code>.github/workflows/pages.yml</code> se dispara en pushes a <code>main</code>/<code>master</code> que toquen <code>docs/site/**</code>, <code>docs/build_site.py</code>, o <code>README.md</code>, más disparo manual <code>workflow_dispatch</code>. Hace:</p>
  <ol>
    <li>Instala la dependencia de build de la documentación (<code>requirements-docs.txt</code>, solo el paquete <code>markdown</code>)</li>
    <li>Ejecuta <code>python3 docs/build_site.py</code> directamente, regenerando cada página bajo <code>docs/site/</code> a partir del fuente Python</li>
    <li>Sube <code>docs/site</code> como artefacto de Pages y lo despliega</li>
  </ol>
  <p>Así que el sitio en vivo siempre se reconstruye desde cero con <code>docs/build_site.py</code> en cada push que cumpla el filtro. No hay script de galería de informes separado ni paso de copia manual. Para previsualizar un cambio antes de hacer push, ejecuta <code>docs/build_site.py</code> localmente con un Python que tenga <code>markdown</code> instalado (el <code>python3</code> normal a menudo no lo tiene; usa el intérprete donde esté instalado <code>requirements-docs.txt</code>) y revisa los ficheros regenerados bajo <code>docs/site/</code>.</p>

</main>
</div>"""
    return shell("Despliegue: documentación bin0racle", "deployment", body, lang_other=("EN", "deployment.html"))


# ---------------------------------------------------------------------------
# Contributing page
# ---------------------------------------------------------------------------
def contributing_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("contributing", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Contributing</h1>
  <p class="page-lead">Repo layout, dev setup, and how the test suite runs.</p>

  <h2 id="structure">Repository Structure</h2>
  <ul>
    <li><code>binoracle/cli.py</code>: the single CLI entry point (<code>binoracle = "binoracle.cli:main"</code> in <code>pyproject.toml</code>), defines every subcommand</li>
    <li><code>binoracle/workflows/</code>: the bulk of the logic: CVE investigation (<code>cve_agent.py</code>), generic/WordPress-specific dynamic verifiers (<code>genericverify.py</code>, <code>wpverify.py</code>), kernel exploit skeletons (<code>kernel_exploit.py</code>), firmware analysis (<code>firmware.py</code>), CVE chaining (<code>cve_chain.py</code>), and more</li>
    <li><code>binoracle/oracles/</code>: thin wrappers around external analysis tools (radare2, angr, pefile, pyelftools, ...) that return structured data; each lazily imports its dependency and degrades gracefully if it's missing</li>
    <li><code>binoracle/rag.py</code> + <code>binoracle/kb/</code>: the local knowledge-base retrieval system (see <a href="architecture.html#rag-layer">Architecture</a>)</li>
    <li><code>binoracle/report/</code>, <code>binoracle/store/</code>: HTML report rendering, session persistence</li>
    <li><code>tests/</code>: the test suite (currently 9 top-level test files plus <code>conftest.py</code>)</li>
    <li><code>docs/build_site.py</code>: generates this wiki (<code>docs/site/</code>)</li>
  </ul>

  <h2 id="setup">Dev Setup</h2>
  <pre><code>git clone https://github.com/beafn28/binoracle
cd binoracle &amp;&amp; pip install -e ".[all]" &amp;&amp; pre-commit install</code></pre>
  <p>The README links to a <code>CONTRIBUTING.md</code> for guidelines: at the time of writing that file doesn't exist in the repo yet; treat this page and the README's own sections as the current source until it's added.</p>

  <h2 id="tests">Running Tests</h2>
  <pre><code>pytest</code></pre>
  <p>Tests are configured in <code>pyproject.toml</code>'s <code>[tool.pytest.ini_options]</code>: a 300-second per-test timeout using the thread-based method (not the default signal-based one, real subprocesses/threads like Docker and r2 need it). Several test files import-guard optional dependencies (pwntools, angr/<code>symbolic</code>, Frida) and skip themselves when those extras aren't installed; install <code>".[elf,dev,web,pwn,symbolic,frida]"</code> to actually exercise them, matching what CI installs.</p>
  <p>Code style: <code>ruff</code> (<code>line-length = 120</code>, <code>target-version = "py310"</code> per <code>[tool.ruff]</code>), <code>mypy</code> for type checking, both listed in the <code>dev</code> optional-dependency group.</p>

  <h2 id="conventions">Conventions</h2>
  <ul>
    <li>Oracles are optional and import-guarded: never make a core code path hard-depend on an analysis library that might not be installed</li>
    <li>New dynamic verifiers (for a new vulnerability class) go in <code>workflows/genericverify.py</code> (framework-agnostic) or <code>workflows/wpverify.py</code> (WordPress-specific), dispatched from <code>workflows/cve_agent.py</code>'s per-vuln-class branches</li>
    <li>Commit messages in this repo's own history favor a <code>type: specific description</code> format (<code>fix:</code>, <code>feat:</code>, <code>data:</code>, <code>engine:</code>, <code>docs:</code>) with the root cause and how it was confirmed, not just what changed; see <a href="changelog.html">Changelog</a> for real examples</li>
  </ul>

</main>
</div>"""
    return shell("Contributing: bin0racle docs", "contributing", body, lang_other=("ES", "contributing-es.html"))


def contributing_es_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("contributing", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Contribuir</h1>
  <p class="page-lead">Estructura del repo, configuración de desarrollo, y cómo corre la suite de tests.</p>

  <h2 id="structure">Estructura del repositorio</h2>
  <ul>
    <li><code>binoracle/cli.py</code>: el único punto de entrada del CLI (<code>binoracle = "binoracle.cli:main"</code> en <code>pyproject.toml</code>), define todos los subcomandos</li>
    <li><code>binoracle/workflows/</code>: el grueso de la lógica: investigación de CVEs (<code>cve_agent.py</code>), verificadores dinámicos genéricos/específicos de WordPress (<code>genericverify.py</code>, <code>wpverify.py</code>), esqueletos de exploit de kernel (<code>kernel_exploit.py</code>), análisis de firmware (<code>firmware.py</code>), encadenado de CVEs (<code>cve_chain.py</code>), y más</li>
    <li><code>binoracle/oracles/</code>: envoltorios ligeros alrededor de herramientas de análisis externas (radare2, angr, pefile, pyelftools, ...) que devuelven datos estructurados; cada uno importa su dependencia de forma perezosa y degrada con elegancia si falta</li>
    <li><code>binoracle/rag.py</code> + <code>binoracle/kb/</code>: el sistema local de recuperación de base de conocimiento (ver <a href="architecture-es.html#rag-layer">Arquitectura</a>)</li>
    <li><code>binoracle/report/</code>, <code>binoracle/store/</code>: renderizado de informes HTML, persistencia de sesión</li>
    <li><code>tests/</code>: la suite de tests (actualmente 9 ficheros de test de nivel superior más <code>conftest.py</code>)</li>
    <li><code>docs/build_site.py</code>: genera esta wiki (<code>docs/site/</code>)</li>
  </ul>

  <h2 id="setup">Configuración de desarrollo</h2>
  <pre><code>git clone https://github.com/beafn28/binoracle
cd binoracle &amp;&amp; pip install -e ".[all]" &amp;&amp; pre-commit install</code></pre>
  <p>El README enlaza a un <code>CONTRIBUTING.md</code> para las directrices: en el momento de escribir esto, ese fichero todavía no existe en el repo; trata esta página y las propias secciones del README como la fuente actual hasta que se añada.</p>

  <h2 id="tests">Ejecutar los Tests</h2>
  <pre><code>pytest</code></pre>
  <p>Los tests se configuran en el <code>[tool.pytest.ini_options]</code> de <code>pyproject.toml</code>: un timeout de 300 segundos por test usando el método basado en hilos (no el basado en señales por defecto, hilos/subprocesos reales como Docker y r2 lo necesitan). Varios ficheros de test se auto-protegen con import-guard para dependencias opcionales (pwntools, angr/<code>symbolic</code>, Frida) y se saltan a sí mismos cuando esos extras no están instalados; instala <code>".[elf,dev,web,pwn,symbolic,frida]"</code> para ejercitarlos de verdad, igual que instala CI.</p>
  <p>Estilo de código: <code>ruff</code> (<code>line-length = 120</code>, <code>target-version = "py310"</code> según <code>[tool.ruff]</code>), <code>mypy</code> para comprobación de tipos, ambos listados en el grupo de dependencias opcionales <code>dev</code>.</p>

  <h2 id="conventions">Convenciones</h2>
  <ul>
    <li>Los oráculos son opcionales y se protegen con import-guard: nunca hagas que una ruta de código central dependa obligatoriamente de una librería de análisis que podría no estar instalada</li>
    <li>Los nuevos verificadores dinámicos (para una nueva clase de vulnerabilidad) van en <code>workflows/genericverify.py</code> (agnóstico de framework) o <code>workflows/wpverify.py</code> (específico de WordPress), despachados desde las ramas por clase-de-vuln de <code>workflows/cve_agent.py</code></li>
    <li>Los mensajes de commit en la propia historia de este repo favorecen un formato <code>tipo: descripción específica</code> (<code>fix:</code>, <code>feat:</code>, <code>data:</code>, <code>engine:</code>, <code>docs:</code>) con la causa raíz y cómo se confirmó, no solo qué cambió; ver <a href="changelog-es.html">Changelog</a> para ejemplos reales</li>
  </ul>

</main>
</div>"""
    return shell("Contribuir: documentación bin0racle", "contributing", body, lang_other=("EN", "contributing.html"))


# ---------------------------------------------------------------------------
# Troubleshooting / FAQ page
# ---------------------------------------------------------------------------
def troubleshooting_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("troubleshooting", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Troubleshooting / FAQ</h1>
  <p class="page-lead">Real issues found and fixed in this project's own history, not generic advice.</p>

  <h2 id="engine">Engine / Verification</h2>

  <h3>A CVE shows "verified" but the evidence clearly describes a failed attempt</h3>
  <p>This was a real, recurring bug class in the verification pipeline: when a CVE investigation runs multiple verification attempts (a weak generic fallback, then a more specific dedicated verifier), the code that applies a verifier's result only had a path to set <code>verified = True</code>: no corresponding path to reset it to <code>False</code>. If an early, loosely-matching check succeeded first (e.g. a <code>confirm_string</code> that happened to appear in every response regardless of the actual exploit working), a later, correct check's failure couldn't undo that. Concretely seen with a Werkzeug debug-console RCE check (the confirm string was literally the exception message that always appears, RCE or not) and a CORS-misconfiguration check (the mock response's own descriptive JSON field matched the confirm string unconditionally). Fixed by excluding vulnerability classes with their own dedicated, more rigorous verifier from the weak generic fallback, not a complete structural fix (the underlying asymmetry is still there for other classes), so treat any "verified" result with an inconsistent or low-confidence <code>detail</code> field with suspicion.</p>

  <h3>A WordPress-plugin CVE with <code>docker_image</code> set never gets a real companion-plugin install</h3>
  <p>Setting both <code>docker_image</code> (a bare image tag) and <code>companion_plugins</code> (plugins the target depends on) routed the investigation to a single-container generic verifier that has no concept of companion plugins at all: the dependency was simply never installed, guaranteeing failure regardless of whether the core vulnerability was real. The fix routes plugin-dependent CVEs through the full WordPress+MySQL lab bootstrap instead, which does install companion plugins.</p>

  <h3>A header-bypass or missing-auth check succeeds for a vulnerability that has nothing to do with headers or auth</h3>
  <p>The heuristic that decided "this custom header looks like an auth-bypass mechanism worth testing" didn't exclude standard headers every modern browser sends automatically (<code>Sec-Fetch-*</code>, <code>Priority</code>, <code>Te</code>), so any CVE whose proof-of-concept was captured from a real browser request could trigger an unrelated auth-bypass probe, which then matched on an overly loose signal (the word "admin" appearing anywhere in a redirect-followed response body, which includes ordinary login pages).</p>

  <h2 id="reports">Reports &amp; Screenshots</h2>

  <h3>A report says "Playwright not available in this container" but Playwright is clearly installed</h3>
  <p>The screenshot-capture code had two silent <code>except Exception: return None</code> blocks: one around the Playwright import, one around the actual capture attempt with a 30-second timeout. Both swallowed the real exception, so "not available" became a catch-all message for several distinct possible causes (an actual missing install, a Chromium revision mismatch, a timeout under concurrent load, a cookie/navigation failure). Fixed to log the real exception instead of guessing from the symptom; if you hit this after the fix, the log will say what actually happened.</p>

  <h2 id="docker">Docker</h2>

  <h3>A build for an x86-only base image hangs or fails on Apple Silicon</h3>
  <p>Set <code>BINORACLE_FORCE_AMD64=1</code> to force <code>--platform linux/amd64</code> on the build: some CVE targets' official Docker images were never published for arm64, and Docker Desktop's own cross-platform emulation needs to be explicitly requested for these.</p>

</main>
</div>"""
    return shell("Troubleshooting: bin0racle docs", "troubleshooting", body, lang_other=("ES", "troubleshooting-es.html"))


def troubleshooting_es_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("troubleshooting", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Solución de problemas / FAQ</h1>
  <p class="page-lead">Problemas reales encontrados y arreglados en la propia historia de este proyecto, no consejos genéricos.</p>

  <h2 id="engine">Motor / Verificación</h2>

  <h3>Un CVE sale "verificado" pero la evidencia describe claramente un intento fallido</h3>
  <p>Este fue un bug real y recurrente en el pipeline de verificación: cuando una investigación de CVE ejecuta varios intentos de verificación (un chequeo genérico débil de respaldo, y luego un verificador dedicado más específico), el código que aplica el resultado de un verificador solo tenía una vía para poner <code>verified = True</code>: ninguna vía correspondiente para devolverlo a <code>False</code>. Si un chequeo temprano y poco preciso tenía éxito primero (p. ej. un <code>confirm_string</code> que resultaba aparecer en cualquier respuesta sin relación con que el exploit funcionara de verdad), el fallo de un chequeo posterior y correcto no podía deshacer eso. Visto concretamente con un chequeo de RCE vía consola de debug de Werkzeug (la cadena de confirmación era literalmente el mensaje de excepción que siempre aparece, haya RCE o no) y un chequeo de mala configuración CORS (el propio campo JSON descriptivo de la respuesta mock coincidía con la cadena de confirmación incondicionalmente). Arreglado excluyendo del chequeo genérico débil a las clases de vulnerabilidad que tienen su propio verificador dedicado y más riguroso, no es un arreglo estructural completo (la asimetría subyacente sigue ahí para otras clases), así que trata con sospecha cualquier resultado "verificado" con un campo <code>detail</code> inconsistente o de baja confianza.</p>

  <h3>Un CVE de plugin de WordPress con <code>docker_image</code> establecido nunca instala de verdad el plugin compañero</h3>
  <p>Establecer a la vez <code>docker_image</code> (un tag de imagen a secas) y <code>companion_plugins</code> (plugins de los que depende el objetivo) enrutaba la investigación a un verificador genérico de un solo contenedor que no tiene ningún concepto de plugins compañeros: la dependencia simplemente nunca se instalaba, garantizando el fallo sin importar si la vulnerabilidad central era real. El arreglo enruta los CVEs dependientes de plugin a través del arranque completo del laboratorio WordPress+MySQL en su lugar, que sí instala los plugins compañeros.</p>

  <h3>Un chequeo de bypass de cabecera o de falta de autenticación tiene éxito para una vulnerabilidad que no tiene nada que ver con cabeceras ni autenticación</h3>
  <p>La heurística que decidía "esta cabecera personalizada parece un mecanismo de bypass de auth que merece probarse" no excluía las cabeceras estándar que cualquier navegador moderno envía automáticamente (<code>Sec-Fetch-*</code>, <code>Priority</code>, <code>Te</code>), así que cualquier CVE cuya prueba de concepto se capturó de una petición de navegador real podía disparar un sondeo de bypass de auth no relacionado, que luego coincidía con una señal demasiado laxa (la palabra "admin" apareciendo en cualquier parte de un cuerpo de respuesta tras seguir una redirección, lo cual incluye páginas de login normales).</p>

  <h2 id="reports">Informes y capturas de Pantalla</h2>

  <h3>Un informe dice "Playwright no disponible en este contenedor" pero Playwright está claramente instalado</h3>
  <p>El código de captura de pantalla tenía dos bloques silenciosos <code>except Exception: return None</code>: uno alrededor de la importación de Playwright, otro alrededor del propio intento de captura con un timeout de 30 segundos. Ambos tragaban la excepción real, así que "no disponible" se convirtió en un mensaje genérico para varias causas posibles distintas (una instalación realmente ausente, un desajuste de revisión de Chromium, un timeout bajo carga concurrente, un fallo de cookie/navegación). Arreglado para registrar la excepción real en vez de adivinar por el síntoma; si te topas con esto tras el arreglo, el log dirá qué pasó de verdad.</p>

  <h2 id="docker">Docker</h2>

  <h3>Un build para una imagen base solo-x86 se cuelga o falla en Apple Silicon</h3>
  <p>Pon <code>BINORACLE_FORCE_AMD64=1</code> para forzar <code>--platform linux/amd64</code> en el build: las imágenes Docker oficiales de algunos objetivos de CVE nunca se publicaron para arm64, y la propia emulación cross-platform de Docker Desktop necesita pedirse explícitamente para estos casos.</p>

</main>
</div>"""
    return shell("Solución de Problemas: documentación bin0racle", "troubleshooting", body, lang_other=("EN", "troubleshooting.html"))


# ---------------------------------------------------------------------------
# Changelog page
# ---------------------------------------------------------------------------
def changelog_page():
    def entry(text):
        return f'<li>{text}</li>'

    d1205 = "\n".join([
        entry("<strong>feat(llm):</strong> autonomous model escalation on reasoning failures (Stage 5b). <code>config.py</code> gained an <code>escalation_model</code> field (<code>BINORACLE_ESCALATION_MODEL</code>); <code>llm/__init__.py</code>'s new <code>make_escalation_backend()</code> mirrors <code>make_fast_backend()</code> in the opposite direction (bigger/slower model instead of smaller/faster). <code>auto_chain.py</code>'s Stage 5b re-hypothesis retry now decides on its own whether to escalate, based on <code>_extract_failure_context()</code>'s failure category (only <code>wrong_body</code>/<code>unknown</code> &mdash; never <code>403</code>/<code>404</code>/<code>timeout</code>/<code>container_crash</code>/<code>server_error</code>, which a bigger model can't fix) and the real pre-attempt-validation confidence from <code>cve_agent.py</code>, now threaded through via <code>result.evidence[\"pre_validate_confidence\"]</code> instead of being discarded (escalates below <code>0.4</code> regardless of category). Validated live comparing <code>qwen2.5-coder:7b</code> vs. <code>:14b</code> on identical CVEs (<em>CVE-2024-1561</em>, <em>CVE-2025-55182</em>): the bigger model reasoned better specifically on hypothesis/classification misses, with no benefit on infrastructure failures &mdash; see <a href=\"architecture.html#llm-escalation\">Architecture: Model Escalation</a>."),
        entry("<strong>feat(verifiers):</strong> generic CMS query-DSL-aware SQLi check. New <code>_check_dsl_filter_sqli()</code> helper in <code>genericverify.py</code> tests each headless CMS's own query-DSL literal-wrapping syntax directly (Ghost's NQL, Strapi's <code>filters[field][$eq]</code>, Directus' <code>filter[field][_eq]</code>, Payload's <code>where[field][equals]</code>) with an error-based signal plus a supplementary boolean TRUE/FALSE differential, instead of a plain SQLi payload the DSL's own parser would reject before it ever reaches SQL. Wired into <code>ghostverify.py</code>, <code>strapiverify.py</code>, <code>directusverify.py</code>, <code>payloadverify.py</code> &mdash; see <a href=\"architecture.html#dsl-sqli\">Architecture: CMS Query-DSL-Aware SQLi</a>."),
        entry("<strong>fix(wpverify):</strong> the PHP7→8 compatibility patcher was wrongly converting abstract/interface methods to static (PHP forbids overriding a non-static abstract method with a static one regardless of <code>$this</code> usage), breaking plugin activation outright; fixed in two passes &mdash; abstract method declarations inside the plugin's own files, and a missing <code>WP_List_Table</code> entry in the hardcoded protected-base-class list for methods inherited from WP core itself."),
        entry("<strong>fix(genericverify):</strong> three time-budgeted loops (<code>sqli_blind</code>'s main time-based probes, its WAF-bypass fallback, and the EL-injection main payload loop) declared <code>budget_s</code> but never checked it, so a probe with a large cross-product of payload variants could burn 10+ minutes past the caller's budget with no report produced; all three now share the same deadline-check pattern used elsewhere in the module."),
        entry("<strong>fix(websource):</strong> GitHub-fallback source resolution picked the highest-starred search result whenever there was no exact name match, which could clone a completely unrelated repo that merely shared a substring with the target package/plugin slug; replaced with a string-similarity floor against the candidate's own repo name, rejecting the fallback outright when even the best match is too dissimilar."),
        entry("<strong>fix(auto_chain):</strong> the wrapper-app stack detector had no Ruby/Rails branch at all, so any Ruby CVE silently fell through to a Python/Flask wrapper instead of a real Ruby process &mdash; confirmed as a genuine missing-branch bug (reproduced identically with two different models on a Rails CVE), not an LLM reasoning gap; added the matching Sinatra prompt, Dockerfile, and Gemfile dispatch entries."),
    ])

    d1204 = "\n".join([
        entry("<strong>fix(cve_chain):</strong> <code>binoracle cve-chain</code> was 100% broken — called a function that never existed anywhere in <code>cve_agent.py</code>'s history. Rewrote against the real <code>investigate_cve()</code> API and reimplemented per-stage HTML report generation; verified end-to-end live with two real CVEs (full NVD lookup, correlation, public-PoC download, per-stage Docker labs, HTML reports)."),
        entry("<strong>fix(web):</strong> Binary Lab's backend ran <code>Popen([\"python\", ...])</code> — a bare interpreter name resolved by PATH order. On a machine with an older Python 2.7 ahead in PATH, every single Binary Lab tool crashed instantly with a <code>SyntaxError</code>. Found via a dedicated real-browser QA pass (Chrome automation driving the actual running app); fixed to <code>sys.executable</code>."),
        entry("<strong>feat(autofuzz):</strong> restored the entire binary trigger-discovery fuzzer API, silently deleted by an unrelated \"doc-string cleanup\" commit; live-verified against a real sample binary."),
        entry("<strong>fix(engine):</strong> <code>binoracle scan</code> crashed on any CVE classified as SQLi (read a <code>CveProfile</code> field that doesn't exist); the Python-deserialization verifier had never confirmed a single CVE (called a <code>_DockerLab</code> method that didn't exist); ~12 more retry/enrichment code paths across <code>cve_agent.py</code>/<code>auto_chain.py</code>/<code>websource.py</code>/<code>wpverify.py</code> silently never ran (wrong module paths, wrong keyword-argument names, dataclasses constructed with fields that don't exist) — each caught by a generic <code>except Exception</code> further up, found via a systematic <code>mypy</code> sweep and verified live, not just read."),
        entry("<strong>fix(autopwn/regress):</strong> both crashed with a cryptic <code>AttributeError</code> on any machine without radare2 installed (a tool registry only registers what's actually available) — added a clear guard instead."),
        entry("<strong>fix:</strong> an operator-precedence bug in <code>patch_intel.py</code>, invalid tuple-annotation syntax in two files (harmless only because of lazy annotations, but wrong), a <code>subprocess.CompletedProcess</code> treated as a string in a WordPress metadata-seeding helper."),
        entry("<strong>docs:</strong> site nav and page TOC are now two independent, fully-collapsible columns with show/hide buttons integrated into the nav bar itself (not a separate floating row); removed every emoji from the documentation and from <code>cve_chain.py</code>'s own real output; full responsive sweep (every 5px from 320px to 1920px) closing three separate mobile/tablet overflow windows the new nav buttons reopened; fixed a false claim about CVE-chain stage preconditions and an architecture page describing the wrong default pipeline."),
    ])

    d1130 = "\n".join([
        entry("<strong>engine:</strong> fixed a class of false positives where a weak, generic verification check could set a CVE to \"verified\" and a later, correct, more specific check's failure had no way to undo it; confirmed live against a Werkzeug debug-console check and a CORS-misconfiguration check."),
        entry("<strong>engine:</strong> fixed WordPress companion-plugin installs being silently skipped whenever <code>docker_image</code> was also set, routing those investigations to a single-container verifier with no concept of plugin dependencies."),
        entry("<strong>engine:</strong> fixed a <code>NameError</code> that crashed every timing-based (blind SQLi style) verification attempt outright."),
        entry("<strong>engine:</strong> fixed an <code>UnboundLocalError</code> regression introduced by an earlier routing fix, and a generic request-chain branch that could clobber a correct WordPress-lab chain result."),
        entry("<strong>engine:</strong> expanded the \"does this header look like an auth-bypass mechanism\" allowlist to exclude standard browser Fetch/Priority headers (<code>Sec-Fetch-*</code>, <code>Priority</code>, <code>Te</code>), which were triggering unrelated auth-bypass probes for any CVE whose PoC was captured from a real browser request."),
        entry("<strong>engine:</strong> screenshot capture now logs the real exception instead of a generic \"Playwright not available\" message on any failure."),
        entry("<strong>feat(web):</strong> replaced the duplicated in-app Docs panel with a redirect to this wiki."),
        entry("<strong>fix(web):</strong> the Docs redirect panel was rendering permanently on top of other tabs due to an inline style overriding the show/hide class toggle."),
        entry("<strong>docs:</strong> removed fabricated CLI commands from the wiki (several commands/flags that never existed in <code>cli.py</code>), removed a marketing-style competitor comparison table, documented the RAG knowledge-base system, fixed a stale inline Roadmap listing already-shipped features as \"planned\"."),
    ])

    d1129 = "\n".join([
        entry("<strong>feat(cve_agent):</strong> new dynamic verifiers: LDAP/XPath injection via boolean oracle, insecure cookies (CWE-614/1004), clickjacking (CWE-1021); and generic verifiers connected for JWT-attack, k8s-SSRF, email-header-injection, Rails mass-assignment vulnerability classes."),
        entry("<strong>fix(engine):</strong> a <code>NameError</code> (<code>_is_admin_ep</code> undefined) in the missing-auth probe, request-chain multipart form support, Docker tag sanitization, 4 systematic improvements to the WordPress verification success rate."),
        entry("<strong>fix(ssrf):</strong> the SSRF callback listener moved from a host-side thread to an in-network Docker container, fixing callbacks from labs on an isolated Docker network."),
        entry("<strong>feat(web):</strong> live batch-run widget, an Investigation Depth dashboard section (PoC/endpoint/blocker quality breakdown), a repairs panel showing real LLM retry statistics instead of placeholder data."),
        entry("<strong>docs:</strong> EN/ES language toggle, Roadmap article, an earlier pass rewriting wiki content for correct CLI commands and real environment variables (a recurring theme, see 2026-11-30 above for the more thorough version of the same cleanup)."),
    ])

    body = f"""
<div class="doc-layout">
{wiki_sidebar("changelog", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Changelog</h1>
  <p class="page-lead">bin0racle is at <code>0.1.0</code> (per <code>pyproject.toml</code>) with no tagged releases yet, so this is recent changes by date rather than a versioned release log. Generated from the project's own commit history.</p>

  <h2 id="d2026-12-05">2026-12-05</h2>
  <ul>
{d1205}
  </ul>

  <h2 id="d2026-12-04">2026-12-04</h2>
  <ul>
{d1204}
  </ul>

  <h2 id="d2026-11-30">2026-11-30</h2>
  <ul>
{d1130}
  </ul>

  <h2 id="d2026-11-29">2026-11-29</h2>
  <ul>
{d1129}
  </ul>

  <p>For the full history: <code>git log --oneline</code> in the repository, or the <a href="https://github.com/beafn28/binoracle/commits/main" target="_blank" rel="noopener">commit history on GitHub</a>.</p>

</main>
</div>"""
    return shell("Changelog: bin0racle docs", "changelog", body, lang_other=("ES", "changelog-es.html"))


def changelog_es_page():
    def entry(text):
        return f'<li>{text}</li>'

    d1205 = "\n".join([
        entry("<strong>feat(llm):</strong> escalada autónoma de modelo ante fallos de razonamiento (Stage 5b). <code>config.py</code> ganó un campo <code>escalation_model</code> (<code>BINORACLE_ESCALATION_MODEL</code>); el nuevo <code>make_escalation_backend()</code> de <code>llm/__init__.py</code> refleja a <code>make_fast_backend()</code> en la dirección opuesta (modelo más grande y lento en vez de más pequeño y rápido). El reintento de re-hipótesis de la Stage 5b en <code>auto_chain.py</code> ahora decide por sí mismo si escalar, según la categoría de fallo de <code>_extract_failure_context()</code> (solo <code>wrong_body</code>/<code>unknown</code> &mdash; nunca <code>403</code>/<code>404</code>/<code>timeout</code>/<code>container_crash</code>/<code>server_error</code>, que un modelo más grande no puede arreglar) y la confianza real de pre-validación de <code>cve_agent.py</code>, ahora propagada vía <code>result.evidence[\"pre_validate_confidence\"]</code> en vez de descartarse (escala por debajo de <code>0.4</code> sin importar la categoría). Validado en vivo comparando <code>qwen2.5-coder:7b</code> contra <code>:14b</code> sobre los mismos CVEs (<em>CVE-2024-1561</em>, <em>CVE-2025-55182</em>): el modelo más grande razonó mejor específicamente en fallos de hipótesis/clasificación, sin beneficio en fallos de infraestructura &mdash; ver <a href=\"architecture-es.html#llm-escalation\">Arquitectura: Escalada de modelo</a>."),
        entry("<strong>feat(verifiers):</strong> chequeo genérico de SQLi consciente del DSL de consulta de CMS. El nuevo helper <code>_check_dsl_filter_sqli()</code> en <code>genericverify.py</code> prueba directamente la sintaxis de literal entre comillas de cada DSL de consulta de CMS headless (el NQL de Ghost, el <code>filters[field][$eq]</code> de Strapi, el <code>filter[field][_eq]</code> de Directus, el <code>where[field][equals]</code> de Payload) con una señal error-based más un diferencial booleano TRUE/FALSE complementario, en vez de un payload de SQLi plano que el propio parser del DSL rechazaría antes de llegar a SQL. Conectado a <code>ghostverify.py</code>, <code>strapiverify.py</code>, <code>directusverify.py</code>, <code>payloadverify.py</code> &mdash; ver <a href=\"architecture-es.html#dsl-sqli\">Arquitectura: SQLi consciente del DSL de CMS</a>."),
        entry("<strong>fix(wpverify):</strong> el parcheador de compatibilidad PHP7→8 convertía erróneamente a estáticos métodos abstractos/de interfaz (PHP prohíbe sobrescribir un método abstracto no estático con uno estático, sin importar el uso de <code>$this</code>), rompiendo directamente la activación de plugins; arreglado en dos pasadas &mdash; declaraciones de métodos abstractos dentro de los propios ficheros del plugin, y una entrada <code>WP_List_Table</code> que faltaba en la lista fija de clases base protegidas, para métodos heredados del propio núcleo de WP."),
        entry("<strong>fix(genericverify):</strong> tres bucles con presupuesto de tiempo (los sondeos principales por tiempo de <code>sqli_blind</code>, su fallback de bypass de WAF, y el bucle principal de payloads de EL-injection) declaraban <code>budget_s</code> pero nunca lo comprobaban, así que un sondeo con un producto cartesiano grande de variantes de payload podía quemar más de 10 minutos por encima del presupuesto del llamador sin producir informe; los tres comparten ahora el mismo patrón de chequeo de deadline usado en el resto del módulo."),
        entry("<strong>fix(websource):</strong> la resolución de fuente por fallback de GitHub elegía el resultado de búsqueda con más estrellas siempre que no había coincidencia exacta de nombre, lo que podía clonar un repositorio completamente no relacionado que solo compartía una subcadena con el slug del paquete/plugin objetivo; reemplazado por un umbral de similitud de cadenas contra el propio nombre del repositorio candidato, descartando el fallback directamente cuando ni la mejor coincidencia se parece lo suficiente."),
        entry("<strong>fix(auto_chain):</strong> el detector de stack de la app wrapper no tenía ninguna rama para Ruby/Rails, así que cualquier CVE de Ruby caía silenciosamente en un wrapper Python/Flask en vez de un proceso Ruby real &mdash; confirmado como un bug genuino de rama faltante (reproducido de forma idéntica con dos modelos distintos sobre un CVE de Rails), no una carencia de razonamiento del LLM; añadidas las entradas de despacho correspondientes para el prompt de Sinatra, el Dockerfile y el Gemfile."),
    ])

    d1204 = "\n".join([
        entry("<strong>fix(cve_chain):</strong> <code>binoracle cve-chain</code> estaba 100% roto — llamaba a una función que nunca existió en toda la historia de <code>cve_agent.py</code>. Reescrito contra la API real de <code>investigate_cve()</code> y reimplementada la generación de informes HTML por etapa; verificado en vivo de extremo a extremo con dos CVEs reales (consulta NVD completa, correlación, descarga de PoC público, laboratorios Docker por etapa, informes HTML)."),
        entry("<strong>fix(web):</strong> el backend de Binary Lab ejecutaba <code>Popen([\"python\", ...])</code> — un nombre de intérprete sin ruta completa, resuelto por el orden del PATH. En una máquina con un Python 2.7 viejo por delante en el PATH, absolutamente todas las herramientas de Binary Lab crasheaban al instante con un <code>SyntaxError</code>. Encontrado mediante una pasada de QA dedicada con navegador real (automatización de Chrome sobre la app realmente corriendo); arreglado a <code>sys.executable</code>."),
        entry("<strong>feat(autofuzz):</strong> restaurada toda la API del fuzzer de descubrimiento de triggers en binarios, borrada silenciosamente por un commit de \"limpieza de docstrings\" no relacionado; verificado en vivo contra un binario de muestra real."),
        entry("<strong>fix(engine):</strong> <code>binoracle scan</code> crasheaba con cualquier CVE clasificado como SQLi (leía un campo de <code>CveProfile</code> que no existe); el verificador de deserialización Python nunca había confirmado una sola CVE (llamaba a un método de <code>_DockerLab</code> que no existía); ~12 rutas más de reintento/enriquecimiento en <code>cve_agent.py</code>/<code>auto_chain.py</code>/<code>websource.py</code>/<code>wpverify.py</code> nunca se habían ejecutado con éxito (rutas de módulo incorrectas, nombres de argumento incorrectos, dataclasses construidas con campos que no existen) — cada una tragada por un <code>except Exception</code> genérico más arriba, encontradas mediante un barrido sistemático de <code>mypy</code> y verificadas en vivo, no solo leídas."),
        entry("<strong>fix(autopwn/regress):</strong> ambas crasheaban con un <code>AttributeError</code> críptico en cualquier máquina sin radare2 instalado (el registro de herramientas solo registra lo que realmente está disponible) — añadida una guardia clara en su lugar."),
        entry("<strong>fix:</strong> un bug de precedencia de operadores en <code>patch_intel.py</code>, sintaxis de anotación de tupla inválida en dos ficheros (inofensiva solo por las anotaciones diferidas, pero incorrecta), un <code>subprocess.CompletedProcess</code> tratado como string en un helper de siembra de metadatos de WordPress."),
        entry("<strong>docs:</strong> la navegación del sitio y el índice de la página ahora son dos columnas independientes y totalmente plegables, con botones de mostrar/ocultar integrados en la propia barra de navegación (no una fila flotante aparte); eliminado cualquier emoji de la documentación y de la salida real de <code>cve_chain.py</code>; barrido responsivo completo (cada 5px de 320px a 1920px) cerrando tres ventanas de desbordamiento móvil/tablet distintas que los nuevos botones habían reabierto; corregida una afirmación falsa sobre las precondiciones de etapa de CVE-chain y una página de arquitectura que describía el pipeline por defecto equivocado."),
    ])

    d1130 = "\n".join([
        entry("<strong>motor:</strong> arreglada una clase de falsos positivos donde un chequeo de verificación genérico y débil podía marcar un CVE como \"verificado\" y el fallo de un chequeo posterior, correcto y más específico, no tenía forma de deshacerlo; confirmado en vivo contra un chequeo de consola de debug de Werkzeug y un chequeo de mala configuración CORS."),
        entry("<strong>motor:</strong> arreglado que las instalaciones de plugins compañeros de WordPress se saltaran silenciosamente siempre que también se establecía <code>docker_image</code>, enrutando esas investigaciones a un verificador de un solo contenedor sin ningún concepto de dependencias de plugins."),
        entry("<strong>motor:</strong> arreglado un <code>NameError</code> que hacía fallar de raíz todo intento de verificación basado en tiempo (estilo SQLi ciega)."),
        entry("<strong>motor:</strong> arreglada una regresión <code>UnboundLocalError</code> introducida por un arreglo de enrutamiento anterior, y una rama genérica de cadena de peticiones que podía sobrescribir un resultado correcto de cadena del laboratorio WordPress."),
        entry("<strong>motor:</strong> ampliada la lista de cabeceras permitidas para \"esta cabecera parece un mecanismo de bypass de auth\", excluyendo las cabeceras estándar Fetch/Priority de navegador (<code>Sec-Fetch-*</code>, <code>Priority</code>, <code>Te</code>), que disparaban sondeos de bypass de auth no relacionados para cualquier CVE cuyo PoC se capturó de una petición de navegador real."),
        entry("<strong>motor:</strong> la captura de pantalla ahora registra la excepción real en vez de un mensaje genérico \"Playwright no disponible\" ante cualquier fallo."),
        entry("<strong>feat(web):</strong> sustituido el panel de Docs duplicado dentro de la app por una redirección a esta wiki."),
        entry("<strong>fix(web):</strong> el panel de redirección de Docs se renderizaba permanentemente encima de otras pestañas por un estilo en línea que sobrescribía el toggle de clase mostrar/ocultar."),
        entry("<strong>docs:</strong> eliminados comandos CLI inventados de la wiki (varios comandos/flags que nunca existieron en <code>cli.py</code>), eliminada una tabla de comparación con competidores estilo marketing, documentado el sistema de base de conocimiento RAG, arreglado un listado de Hoja de Ruta obsoleto que presentaba funcionalidades ya lanzadas como \"planeadas\"."),
    ])

    d1129 = "\n".join([
        entry("<strong>feat(cve_agent):</strong> nuevos verificadores dinámicos: inyección LDAP/XPath vía oráculo booleano, cookies inseguras (CWE-614/1004), clickjacking (CWE-1021); y verificadores genéricos conectados para las clases de vulnerabilidad de ataque JWT, SSRF en k8s, inyección de cabecera de email, asignación masiva en Rails."),
        entry("<strong>fix(engine):</strong> un <code>NameError</code> (<code>_is_admin_ep</code> sin definir) en el sondeo de falta de autenticación, soporte multipart en cadenas de peticiones, saneado de tags Docker, 4 mejoras sistemáticas a la tasa de éxito de verificación de WordPress."),
        entry("<strong>fix(ssrf):</strong> el listener de callback SSRF se movió de un hilo en el host a un contenedor Docker dentro de la red, arreglando los callbacks desde laboratorios en una red Docker aislada."),
        entry("<strong>feat(web):</strong> widget de lote en vivo, una sección de dashboard de Profundidad de Investigación (desglose de calidad de PoC/endpoint/bloqueo), un panel de reparaciones mostrando estadísticas reales de reintentos del LLM en vez de datos de relleno."),
        entry("<strong>docs:</strong> conmutador de idioma EN/ES, artículo de Hoja de Ruta, una pasada anterior reescribiendo contenido de la wiki para comandos CLI correctos y variables de entorno reales (un tema recurrente, ver el 2026-11-30 de arriba para la versión más exhaustiva de la misma limpieza)."),
    ])

    body = f"""
<div class="doc-layout">
{wiki_sidebar("changelog", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Changelog</h1>
  <p class="page-lead">bin0racle está en la versión <code>0.1.0</code> (según <code>pyproject.toml</code>) sin releases etiquetados todavía, así que esto son cambios recientes por fecha en vez de un log de versiones. Generado a partir del propio historial de commits del proyecto.</p>

  <h2 id="d2026-12-05">05-12-2026</h2>
  <ul>
{d1205}
  </ul>

  <h2 id="d2026-12-04">04-12-2026</h2>
  <ul>
{d1204}
  </ul>

  <h2 id="d2026-11-30">30-11-2026</h2>
  <ul>
{d1130}
  </ul>

  <h2 id="d2026-11-29">29-11-2026</h2>
  <ul>
{d1129}
  </ul>

  <p>Para el historial completo: <code>git log --oneline</code> en el repositorio, o el <a href="https://github.com/beafn28/binoracle/commits/main" target="_blank" rel="noopener">historial de commits en GitHub</a>.</p>

</main>
</div>"""
    return shell("Changelog: documentación bin0racle", "changelog", body, lang_other=("EN", "changelog.html"))


# ---------------------------------------------------------------------------
# CVE Chains page
# ---------------------------------------------------------------------------
def cve_chains_page():
    chain_svg = """<svg viewBox="0 0 760 180" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-height:200px;font-family:system-ui,sans-serif">
  <defs>
    <marker id="arr2" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
      <path d="M0,0 L0,6 L8,3 z" fill="#58a6ff"/>
    </marker>
  </defs>
  <rect x="10" y="10" width="740" height="160" rx="10" fill="#161b22" stroke="#30363d"/>
  <rect x="30" y="45" width="130" height="90" rx="8" fill="#0d2847" stroke="#58a6ff"/>
  <text x="95" y="80" text-anchor="middle" fill="#58a6ff" font-size="12" font-weight="700">CVE-A</text>
  <text x="95" y="97" text-anchor="middle" fill="#8b949e" font-size="10">Initial access</text>
  <text x="95" y="113" text-anchor="middle" fill="#8b949e" font-size="9">e.g. auth bypass</text>
  <line x1="162" y1="90" x2="210" y2="90" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arr2)"/>
  <text x="186" y="82" text-anchor="middle" fill="#8b949e" font-size="9">pivot</text>
  <rect x="212" y="45" width="130" height="90" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="277" y="80" text-anchor="middle" fill="#bc8cff" font-size="12" font-weight="700">CVE-B</text>
  <text x="277" y="97" text-anchor="middle" fill="#8b949e" font-size="10">Privilege escalation</text>
  <text x="277" y="113" text-anchor="middle" fill="#8b949e" font-size="9">e.g. LPE / SUID</text>
  <line x1="344" y1="90" x2="392" y2="90" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arr2)"/>
  <text x="368" y="82" text-anchor="middle" fill="#8b949e" font-size="9">chain</text>
  <rect x="394" y="45" width="130" height="90" rx="8" fill="#0d2847" stroke="#d29922"/>
  <text x="459" y="80" text-anchor="middle" fill="#d29922" font-size="12" font-weight="700">CVE-C</text>
  <text x="459" y="97" text-anchor="middle" fill="#8b949e" font-size="10">Lateral movement</text>
  <text x="459" y="113" text-anchor="middle" fill="#8b949e" font-size="9">e.g. RCE / SSRF</text>
  <line x1="526" y1="90" x2="574" y2="90" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arr2)"/>
  <text x="550" y="82" text-anchor="middle" fill="#8b949e" font-size="9">exploit</text>
  <rect x="576" y="45" width="130" height="90" rx="8" fill="#1a3822" stroke="#3fb950"/>
  <text x="641" y="80" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="700">GOAL</text>
  <text x="641" y="97" text-anchor="middle" fill="#8b949e" font-size="10">Full compromise</text>
  <text x="641" y="113" text-anchor="middle" fill="#8b949e" font-size="9">root / data exfil</text>
</svg>"""

    body = f"""
<div class="doc-layout">
{wiki_sidebar("cve-chains", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">CVE Chains</h1>
  <p class="page-lead">A CVE chain is an ordered sequence of two or more vulnerabilities that, when exploited in sequence, achieve an impact impossible with any single CVE alone. bin0racle's <code>cve-chain</code> command investigates every CVE in the chain and synthesises an end-to-end attack narrative.</p>

  <h2 id="what-is">What are CVE chains?</h2>
  <p>Many real-world attacks require multiple steps:</p>
  <ol>
    <li>An unauthenticated attacker exploits an <strong>auth bypass</strong> (CVE-A) to gain a low-privilege session.</li>
    <li>From that session they exploit a <strong>local privilege escalation</strong> (CVE-B) to gain root on the host.</li>
    <li>From root they pivot via an <strong>SSRF or RCE</strong> (CVE-C) to reach an internal service.</li>
  </ol>
  <p>Each CVE alone might be rated MEDIUM. The chain is effectively CRITICAL. bin0racle classifies each CVE's role in the chain and tracks the precondition/postcondition hand-off between consecutive stages across the full sequence.</p>

  <div id="diagram" style="margin:1.5rem 0;border:1px solid var(--brd);border-radius:var(--r);overflow:hidden;padding:1.5rem;background:var(--surf)">
    {chain_svg}
  </div>
  <p style="font-size:.82rem;color:var(--muted);text-align:center;margin-top:.25rem">Figure 1. A three-CVE attack chain: initial access → privilege escalation → lateral movement → full compromise.</p>

  <h2 id="pipeline">Chain Pipeline</h2>
  <p>When you invoke <code>binoracle cve-chain CVE-A CVE-B CVE-C</code>, <code>run_chain()</code> (<code>workflows/cve_chain.py</code>):</p>
  <ol>
    <li>Fetches each CVE's NVD description and classifies its role (<code>web_rce</code>, <code>lateral</code>, <code>local_privesc</code>, <code>persistence</code>, or <code>other</code>) from keyword signals in that description.</li>
    <li>Sorts the stages into attack order by role (web RCE first, persistence last), regardless of the order you passed them in.</li>
    <li>Assigns each stage a <strong>precondition</strong> (the previous stage's postcondition, or a role-appropriate default for the first stage) and investigates it with the same engine <code>binoracle investigate</code> uses (NVD lookup, LLM hypothesis, source grounding, Docker verification). The precondition is logged as a progress message for the narrative, but each stage's investigation still runs independently — it is not fed back into the investigation itself.</li>
    <li>Builds a markdown <strong>narrative</strong> across all stages with their verified/error status, and writes each stage's own per-CVE HTML report under <code>--out</code>.</li>
  </ol>

  <h2 id="command">Command Reference</h2>
  <pre><code>binoracle cve-chain &lt;CVE-1&gt; [&lt;CVE-2&gt; ...] [options]

Options:
  --out DIR                Output directory for per-CVE HTML reports (default: .)

Examples:
  # Two-step: auth bypass + privilege escalation
  binoracle cve-chain CVE-2024-1071 CVE-2023-23752 --out reports/

  # Three-step chain
  binoracle cve-chain CVE-2023-1 CVE-2023-2 CVE-2023-3 --out reports/</code></pre>

  <div class="doc-callout tip">
    <strong>Tip:</strong> You don't have to pass CVEs in exploit order. <code>run_chain()</code> classifies each CVE's role from its NVD description (<code>web_rce</code>, <code>lateral</code>, <code>local_privesc</code>, <code>persistence</code>, or <code>other</code>) and sorts the stages into that order itself before investigating them.
  </div>

  <h2 id="examples">Example chains</h2>
  <h3>WordPress: subscriber takeover → admin file write</h3>
  <pre><code>binoracle cve-chain CVE-2024-1071 CVE-2024-27956 --out wp-chain/</code></pre>
  <p><strong>CVE-2024-1071</strong>: SQL injection via Ultimate Member plugin lets an unauthenticated user read the <code>wp_users</code> table and extract hashed passwords or directly set a known password via the injection.<br>
  <strong>CVE-2024-27956</strong>: WP-Automatic plugin RCE via SQLi with authenticated user; using the credentials from CVE-1, an attacker gains admin-level file write, achieving full RCE.</p>

  <h3>Apache + local: information disclosure → RCE</h3>
  <pre><code>binoracle cve-chain CVE-2021-41773 CVE-2021-42013 --out apache-chain/</code></pre>
  <p><strong>CVE-2021-41773</strong>: Apache 2.4.49 path traversal: read /etc/passwd, discover enabled CGI modules.<br>
  <strong>CVE-2021-42013</strong>: Apache 2.4.49/50 RCE via path traversal in CGI: combine with the traversal to achieve unauthenticated code execution.</p>

  <h3>Container escape chain</h3>
  <pre><code>binoracle cve-chain CVE-2022-0492 CVE-2022-25636 --out escape-chain/</code></pre>
  <p><strong>CVE-2022-0492</strong>: Linux cgroup v1 container escape: from container to host namespace.<br>
  <strong>CVE-2022-25636</strong>: Netfilter heap out-of-bounds write for LPE: escalate to root on the host after escape.</p>

  <h2 id="output">Output Format</h2>
  <p><code>render_chain()</code> renders a markdown summary: a per-stage table (role, CVE, verified, duration) followed by a narrative section built by <code>_build_narrative()</code>, one block per stage with its precondition, postcondition, verified/error status and report path, and a closing line stating whether the chain was fully verified, partially verified, or only investigated:</p>
  <pre><code>## Multi-CVE exploit chain (2 CVEs)
CVEs: CVE-2024-1071, CVE-2024-27956
Duration: 142.3s

| Stage | CVE | Role | Verified | Duration |
|-------|-----|------|:--------:|---------|
| 1 | CVE-2024-1071 | web_rce | yes | 61.4s |
| 2 | CVE-2024-27956 | web_rce | yes | 80.9s |

## Exploit chain narrative

**Stage 1: WEB_RCE — CVE-2024-1071** VERIFIED
  - Pre: _Attacker has network access to the target web service._
  - Post: _Attacker has remote code execution via CVE-2024-1071 (unprivileged shell, e.g. www-data)._
  - Report: `wp-chain/CVE-2024-1071.html`

**Stage 2: WEB_RCE — CVE-2024-27956** VERIFIED
  - Pre: _Attacker has remote code execution via CVE-2024-1071 (unprivileged shell, e.g. www-data)._
  - Post: _Attacker has remote code execution via CVE-2024-27956 (unprivileged shell, e.g. www-data)._
  - Report: `wp-chain/CVE-2024-27956.html`

**Chain fully verified** — all 2 stages confirmed in sandbox.</code></pre>
  <p>Each stage's own per-CVE HTML report (the same report <code>binoracle investigate</code> would produce for that CVE alone, respecting <code>BINORACLE_LANG</code>) is written under <code>--out</code>; the narrative above is the chain-level synthesis across all of them, and it's always plain English markdown regardless of <code>BINORACLE_LANG</code> -- <code>render_chain()</code>/<code>_build_narrative()</code> in <code>cve_chain.py</code> don't take a language parameter.</p>

</main>
</div>"""
    return shell("CVE Chains: bin0racle docs", "cve-chains", body, lang_other=("ES", "cve-chains-es.html"))


def cve_chains_es_page():
    chain_svg = """<svg viewBox="0 0 760 180" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-height:200px;font-family:system-ui,sans-serif">
  <defs>
    <marker id="arr2es" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
      <path d="M0,0 L0,6 L8,3 z" fill="#58a6ff"/>
    </marker>
  </defs>
  <rect x="10" y="10" width="740" height="160" rx="10" fill="#161b22" stroke="#30363d"/>
  <rect x="30" y="45" width="130" height="90" rx="8" fill="#0d2847" stroke="#58a6ff"/>
  <text x="95" y="80" text-anchor="middle" fill="#58a6ff" font-size="12" font-weight="700">CVE-A</text>
  <text x="95" y="97" text-anchor="middle" fill="#8b949e" font-size="10">Acceso inicial</text>
  <text x="95" y="113" text-anchor="middle" fill="#8b949e" font-size="9">ej. bypass de auth</text>
  <line x1="162" y1="90" x2="210" y2="90" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arr2es)"/>
  <text x="186" y="82" text-anchor="middle" fill="#8b949e" font-size="9">pivote</text>
  <rect x="212" y="45" width="130" height="90" rx="8" fill="#0d2847" stroke="#bc8cff"/>
  <text x="277" y="80" text-anchor="middle" fill="#bc8cff" font-size="12" font-weight="700">CVE-B</text>
  <text x="277" y="97" text-anchor="middle" fill="#8b949e" font-size="10">Escalada de privilegios</text>
  <text x="277" y="113" text-anchor="middle" fill="#8b949e" font-size="9">ej. LPE / SUID</text>
  <line x1="344" y1="90" x2="392" y2="90" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arr2es)"/>
  <text x="368" y="82" text-anchor="middle" fill="#8b949e" font-size="9">cadena</text>
  <rect x="394" y="45" width="130" height="90" rx="8" fill="#0d2847" stroke="#d29922"/>
  <text x="459" y="80" text-anchor="middle" fill="#d29922" font-size="12" font-weight="700">CVE-C</text>
  <text x="459" y="97" text-anchor="middle" fill="#8b949e" font-size="10">Movimiento lateral</text>
  <text x="459" y="113" text-anchor="middle" fill="#8b949e" font-size="9">ej. RCE / SSRF</text>
  <line x1="526" y1="90" x2="574" y2="90" stroke="#58a6ff" stroke-width="1.5" marker-end="url(#arr2es)"/>
  <text x="550" y="82" text-anchor="middle" fill="#8b949e" font-size="9">explotar</text>
  <rect x="576" y="45" width="130" height="90" rx="8" fill="#1a3822" stroke="#3fb950"/>
  <text x="641" y="80" text-anchor="middle" fill="#3fb950" font-size="12" font-weight="700">META</text>
  <text x="641" y="97" text-anchor="middle" fill="#8b949e" font-size="10">Compromiso total</text>
  <text x="641" y="113" text-anchor="middle" fill="#8b949e" font-size="9">root / exfiltración</text>
</svg>"""

    body = f"""
<div class="doc-layout">
{wiki_sidebar("cve-chains", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Cadenas de CVEs</h1>
  <p class="page-lead">Una cadena de CVEs es una secuencia ordenada de dos o más vulnerabilidades que, explotadas en secuencia, logran un impacto imposible con cualquier CVE individual. El comando <code>cve-chain</code> de bin0racle investiga cada CVE de la cadena y sintetiza una narrativa de ataque de extremo a extremo.</p>

  <h2 id="what-is">¿Qué son las cadenas de CVEs?</h2>
  <p>Muchos ataques reales requieren varios pasos:</p>
  <ol>
    <li>Un atacante no autenticado explota un <strong>bypass de autenticación</strong> (CVE-A) para obtener una sesión de bajo privilegio.</li>
    <li>Desde esa sesión explota una <strong>escalada de privilegios local</strong> (CVE-B) para obtener root en el host.</li>
    <li>Desde root pivota mediante un <strong>SSRF o RCE</strong> (CVE-C) para alcanzar un servicio interno.</li>
  </ol>
  <p>Cada CVE por separado podría clasificarse como MEDIO. La cadena es, en la práctica, CRÍTICA. bin0racle clasifica el rol de cada CVE en la cadena y rastrea el traspaso de precondición/postcondición entre etapas consecutivas a lo largo de toda la secuencia.</p>

  <div id="diagram" style="margin:1.5rem 0;border:1px solid var(--brd);border-radius:var(--r);overflow:hidden;padding:1.5rem;background:var(--surf)">
    {chain_svg}
  </div>
  <p style="font-size:.82rem;color:var(--muted);text-align:center;margin-top:.25rem">Figura 1. Una cadena de ataque de tres CVEs: acceso inicial → escalada de privilegios → movimiento lateral → compromiso total.</p>

  <h2 id="pipeline">Pipeline de la Cadena</h2>
  <p>Cuando invocas <code>binoracle cve-chain CVE-A CVE-B CVE-C</code>, <code>run_chain()</code> (<code>workflows/cve_chain.py</code>):</p>
  <ol>
    <li>Obtiene la descripción NVD de cada CVE y clasifica su rol (<code>web_rce</code>, <code>lateral</code>, <code>local_privesc</code>, <code>persistence</code> u <code>other</code>) a partir de señales de palabras clave en esa descripción.</li>
    <li>Ordena las etapas en orden de ataque según el rol (RCE web primero, persistencia al final), sin importar el orden en que las pasaste.</li>
    <li>Asigna a cada etapa una <strong>precondición</strong> (la postcondición de la etapa anterior, o un valor por defecto apropiado al rol para la primera etapa) y la investiga con el mismo motor que usa <code>binoracle investigate</code> (consulta NVD, hipótesis del LLM, grounding en el código fuente, verificación en Docker). La precondición se registra como mensaje de progreso para la narrativa, pero cada etapa se investiga de forma independiente — no se reintroduce en la investigación en sí.</li>
    <li>Construye una <strong>narrativa</strong> en markdown a través de todas las etapas con su estado verificado/error, y escribe el informe HTML propio de cada etapa bajo <code>--out</code>.</li>
  </ol>

  <h2 id="command">Referencia de comandos</h2>
  <pre><code>binoracle cve-chain &lt;CVE-1&gt; [&lt;CVE-2&gt; ...] [opciones]

Opciones:
  --out DIR                Directorio de salida para los informes HTML por CVE (por defecto: .)

Ejemplos:
  # Dos pasos: bypass de auth + escalada de privilegios
  binoracle cve-chain CVE-2024-1071 CVE-2023-23752 --out reports/

  # Cadena de tres pasos
  binoracle cve-chain CVE-2023-1 CVE-2023-2 CVE-2023-3 --out reports/</code></pre>

  <div class="doc-callout tip">
    <strong>Consejo:</strong> No es necesario pasar los CVEs en orden de explotación. <code>run_chain()</code> clasifica el rol de cada CVE a partir de su descripción NVD (<code>web_rce</code>, <code>lateral</code>, <code>local_privesc</code>, <code>persistence</code> u <code>other</code>) y ordena las etapas en ese orden por sí mismo antes de investigarlas.
  </div>

  <h2 id="examples">Ejemplos de cadenas</h2>
  <h3>WordPress: toma de cuenta de subscriptor → escritura de archivo como admin</h3>
  <pre><code>binoracle cve-chain CVE-2024-1071 CVE-2024-27956 --out wp-chain/</code></pre>
  <p><strong>CVE-2024-1071</strong>: inyección SQL vía el plugin Ultimate Member que permite a un usuario no autenticado leer la tabla <code>wp_users</code> y extraer contraseñas hasheadas, o fijar directamente una contraseña conocida mediante la inyección.<br>
  <strong>CVE-2024-27956</strong>: RCE del plugin WP-Automatic vía SQLi con usuario autenticado; usando las credenciales del CVE-1, un atacante obtiene escritura de archivos a nivel admin, logrando RCE completo.</p>

  <h3>Apache + local: divulgación de información → RCE</h3>
  <pre><code>binoracle cve-chain CVE-2021-41773 CVE-2021-42013 --out apache-chain/</code></pre>
  <p><strong>CVE-2021-41773</strong>: path traversal en Apache 2.4.49: lee /etc/passwd, descubre módulos CGI habilitados.<br>
  <strong>CVE-2021-42013</strong>: RCE en Apache 2.4.49/50 vía path traversal en CGI: se combina con el traversal para lograr ejecución de código no autenticada.</p>

  <h3>Cadena de escape de contenedor</h3>
  <pre><code>binoracle cve-chain CVE-2022-0492 CVE-2022-25636 --out escape-chain/</code></pre>
  <p><strong>CVE-2022-0492</strong>: escape de contenedor vía cgroup v1 de Linux: del contenedor al namespace del host.<br>
  <strong>CVE-2022-25636</strong>: escritura heap fuera de límites en Netfilter para LPE: escala a root en el host tras el escape.</p>

  <h2 id="output">Formato de salida</h2>
  <p><code>render_chain()</code> genera un resumen en markdown: una tabla por etapa (rol, CVE, verificado, duración) seguida de una sección narrativa construida por <code>_build_narrative()</code>, un bloque por etapa con su precondición, postcondición, estado verificado/error y ruta del informe, y una línea final indicando si la cadena quedó totalmente verificada, parcialmente verificada, o solo investigada:</p>
  <pre><code>## Multi-CVE exploit chain (2 CVEs)
CVEs: CVE-2024-1071, CVE-2024-27956
Duration: 142.3s

| Stage | CVE | Role | Verified | Duration |
|-------|-----|------|:--------:|---------|
| 1 | CVE-2024-1071 | web_rce | yes | 61.4s |
| 2 | CVE-2024-27956 | web_rce | yes | 80.9s |

## Exploit chain narrative

**Stage 1: WEB_RCE — CVE-2024-1071** VERIFIED
  - Pre: _Attacker has network access to the target web service._
  - Post: _Attacker has remote code execution via CVE-2024-1071 (unprivileged shell, e.g. www-data)._
  - Report: `wp-chain/CVE-2024-1071.html`

**Stage 2: WEB_RCE — CVE-2024-27956** VERIFIED
  - Pre: _Attacker has remote code execution via CVE-2024-1071 (unprivileged shell, e.g. www-data)._
  - Post: _Attacker has remote code execution via CVE-2024-27956 (unprivileged shell, e.g. www-data)._
  - Report: `wp-chain/CVE-2024-27956.html`

**Chain fully verified** — all 2 stages confirmed in sandbox.</code></pre>
  <p>El informe propio de cada etapa (el mismo informe HTML por CVE que generaría <code>binoracle investigate</code> para esa CVE sola, respetando <code>BINORACLE_LANG</code>) se escribe bajo <code>--out</code>; la narrativa anterior es la síntesis a nivel de cadena sobre todas ellas, y siempre se emite como markdown en inglés sin importar <code>BINORACLE_LANG</code> -- <code>render_chain()</code>/<code>_build_narrative()</code> en <code>cve_chain.py</code> no reciben parámetro de idioma.</p>

</main>
</div>"""
    return shell("Cadenas de CVEs: documentación bin0racle", "cve-chains", body, lang_other=("EN", "cve-chains.html"))


# ---------------------------------------------------------------------------
# CVE Results page: every CVE investigation attempted, read live from
# binoracle_batch_reports/*.json at build time -- not a hand-maintained list,
# so it can never drift out of sync the way ROADMAP.md's hardcoded "52/79"
# count did (see the 2026-12-06 fix commit). Includes NOT-verified CVEs with
# their real blocker, on purpose: the point of this page is to show the whole
# corpus honestly, not a curated list of successes.
# ---------------------------------------------------------------------------
def _count_mcp_tools():
    """Counts real `@_tool(...)` registrations in mcp_server.py at build time, instead of a
    hand-typed number -- found FAQ saying "119 tools" while the real count (checked live
    the same day) was 95, off by nearly a quarter. Returns 0 (callers should fall back to a
    hedged "~100"-style phrasing) if the file can't be read, rather than guessing."""
    try:
        with open(os.path.join(ROOT, "binoracle", "mcp_server.py"), encoding="utf-8") as f:
            src = f.read()
    except Exception:
        return 0
    return len(re.findall(r'^@_tool\(', src, re.MULTILINE))


def _load_cve_results():
    import glob, json, re
    reports_dir = os.path.join(ROOT, "binoracle_batch_reports")
    rows = []
    for fp in sorted(glob.glob(os.path.join(reports_dir, "CVE-*.json"))):
        try:
            with open(fp, encoding="utf-8") as f:
                d = json.load(f)
        except Exception:
            continue
        cve_id = os.path.basename(fp)[:-len(".json")]
        notes = d.get("llm_notes") or {}
        cms = (d.get("cms") or "").strip()
        img = (notes.get("docker_image") or "").strip()
        # Best-effort technology label: explicit `cms` field first, else derive a short
        # name from the Docker image tag (strip registry/namespace and version), else
        # "generic" (a plain Dockerfile/compose target with no named base image yet).
        if cms:
            tech = cms
        elif img:
            tech = img.split(":")[0].split("/")[-1]
        else:
            tech = "generic"
        vclass = notes.get("vuln_class") or d.get("vuln_class") or "unknown"
        verified = bool(d.get("verified"))
        reason = ""
        if not verified:
            blockers = d.get("blockers") or []
            if blockers:
                # Blockers are long free-text sentences, often with a " -- " explanation
                # clause or a bracketed "[INCONCLUSIVO...]" qualifier tacked on -- take
                # just the first clause so the table stays scannable; the full text is
                # still in the JSON for anyone who wants it.
                b0 = re.split(r"\s*--\s*|\s*\[", blockers[0])[0].strip()
                if len(b0) > 160:
                    b0 = b0[:160].rsplit(" ", 1)[0] + "…"
                reason = b0
        rows.append({"id": cve_id, "tech": tech, "vclass": vclass,
                    "verified": verified, "reason": reason,
                    "taxonomy": (d.get("blocker_taxonomy") or "").strip()})
    return rows


def _cve_results_by_class(rows):
    from collections import OrderedDict
    by_class = OrderedDict()
    for r in rows:
        c = by_class.setdefault(r["vclass"], {"total": 0, "verified": 0})
        c["total"] += 1
        if r["verified"]:
            c["verified"] += 1
    # Most-attempted class first -- purely a reading-order choice, not a ranking claim.
    return sorted(by_class.items(), key=lambda kv: kv[1]["total"], reverse=True)


# Human-readable labels for the fixed BLOCKER_TAXONOMY_VALUES enum (see
# classify_blocker_taxonomy() in workflows/cve_agent.py) -- kept in sync with that enum by hand
# since it is deliberately closed/small; any category added there needs a matching label here.
_BLOCKER_TAXONOMY_LABELS_EN = {
    "infra_db_backend": "Lab's DB engine doesn't match what the real PoC needs",
    "infra_auth_required": "Blocked by authentication/authorization never cleared",
    "infra_lab_failed_to_boot": "Docker lab never reached a running state",
    "endpoint_param_mismatch": "Lab booted and took real requests, but the guessed endpoint/param wasn't the real one",
    "llm_hallucinated_source": "Hypothesis pointed at code/URL that doesn't exist or isn't the real one",
    "budget_exhausted": "Time/retry budget ran out before confirmation",
    "unclassified": "No clear signal applied, or report predates this field (added 2026-12-06)",
}
_BLOCKER_TAXONOMY_LABELS_ES = {
    "infra_db_backend": "El motor de BD del laboratorio no coincide con el que necesita el PoC real",
    "infra_auth_required": "Bloqueado por autenticación/autorización nunca superada",
    "infra_lab_failed_to_boot": "El laboratorio Docker nunca llegó a un estado arrancado",
    "endpoint_param_mismatch": "El laboratorio arrancó y recibió peticiones reales, pero el endpoint/parámetro adivinado no era el real",
    "llm_hallucinated_source": "La hipótesis apuntaba a código/URL que no existe o no es el real",
    "budget_exhausted": "Se agotó el presupuesto de tiempo/reintentos antes de confirmar",
    "unclassified": "Ninguna señal clara aplica, o el informe es anterior a este campo (añadido el 2026-12-06)",
}


def _cve_results_by_taxonomy(rows):
    from collections import OrderedDict
    by_tax = OrderedDict()
    for r in rows:
        if r["verified"]:
            continue
        tax = r["taxonomy"] or "unclassified"
        by_tax[tax] = by_tax.get(tax, 0) + 1
    return sorted(by_tax.items(), key=lambda kv: kv[1], reverse=True)


def cve_results_page():
    rows = _load_cve_results()
    total = len(rows)
    verified = sum(1 for r in rows if r["verified"])
    rate = round(100 * verified / total, 1) if total else 0.0

    class_trs = "\n".join(
        f'<tr><td><code>{cls}</code></td><td>{stats["total"]}</td>'
        f'<td>{stats["verified"]}</td>'
        f'<td>{round(100*stats["verified"]/stats["total"]) if stats["total"] else 0}%</td></tr>'
        for cls, stats in _cve_results_by_class(rows)
    )

    full_trs = "\n".join(
        f'<tr><td><code>{r["id"]}</code></td><td>{r["tech"] or "&mdash;"}</td>'
        f'<td><code>{r["vclass"]}</code></td>'
        + (f'<td class="cmp-yes">verified</td><td>&mdash;</td></tr>' if r["verified"]
           else f'<td class="cmp-no">not verified</td><td>{r["reason"] or "&mdash;"}</td></tr>')
        for r in rows
    )

    tax_rows = _cve_results_by_taxonomy(rows)
    not_verified_total = sum(n for _, n in tax_rows)
    tax_trs = "\n".join(
        f'<tr><td><code>{tax}</code></td>'
        f'<td>{_BLOCKER_TAXONOMY_LABELS_EN.get(tax, tax)}</td>'
        f'<td>{n}</td>'
        f'<td>{round(100*n/not_verified_total) if not_verified_total else 0}%</td></tr>'
        for tax, n in tax_rows
    )

    body = f"""
<div class="doc-layout">
  {wiki_sidebar("cve-results", "en")}
  <main class="doc-content">
    <h1 id="overview">CVE Results</h1>
    <p class="page-lead">Every CVE investigation attempted by the engine, read directly from <code>binoracle_batch_reports/*.json</code> at build time -- including the ones that did not verify, with the real reason. Not a curated list of successes.</p>

    <div class="doc-callout tip">
      <strong>What "verified" means here.</strong> A CVE counts as verified only when the engine produced a concrete artifact in its own ephemeral Docker lab: extracted data for SQLi, executed code for RCE, a fired marker for XSS, a retrieved internal resource for SSRF, and so on -- never an HTTP status code or an LLM's own confidence statement alone (see the <a href="security.html">Security Model</a> page). "Not verified" is the default, honest outcome for a CVE the engine attempted and could not confirm within its time budget; it does not mean the vulnerability is false, only that this run did not produce evidence for it.</p>
    </div>

    <div class="doc-metrics">
      <div class="doc-metric"><div class="metric-value">{total}</div><div class="metric-label">CVEs attempted</div></div>
      <div class="doc-metric"><div class="metric-value">{verified}</div><div class="metric-label">Verified</div></div>
      <div class="doc-metric"><div class="metric-value">{rate}%</div><div class="metric-label">Verification rate</div></div>
    </div>

    <h2 id="by-class">By Vulnerability Class</h2>
    <p>The vulnerability class is whatever the engine's own LLM hypothesis or source-code grounding assigned for that CVE -- some are broad (<code>sqli</code>), some narrower (<code>werkzeug-debug</code>); this is a direct readout of <code>llm_notes.vuln_class</code>, not a hand-curated taxonomy.</p>
    <table>
      <thead><tr><th>Class</th><th>Attempted</th><th>Verified</th><th>Rate</th></tr></thead>
      <tbody>{class_trs}</tbody>
    </table>

    <h2 id="by-blocker">By Blocker Category</h2>
    <p>A structured, fixed-enum classification of <em>why</em> each not-verified CVE didn't confirm -- <code>blocker_taxonomy</code>, derived from signals the engine already computes elsewhere in its pipeline (lab boot state, auth-gate detection, source-fetch success, retry-loop exhaustion), never a hand-typed per-CVE reason. See <code>classify_blocker_taxonomy()</code> in <code>workflows/cve_agent.py</code> for the exact logic. This field was added on 2026-12-06, so reports investigated before that date fall into <code>unclassified</code> by construction, not because the engine couldn't tell -- the breakdown below will become more informative as the corpus grows forward from here.</p>
    <table>
      <thead><tr><th>Category</th><th>Meaning</th><th>Count</th><th>Share of not-verified</th></tr></thead>
      <tbody>{tax_trs}</tbody>
    </table>

    <h2 id="full-table">Full CVE List</h2>
    <p>Technology is the engine's <code>cms</code> field when set, else a short name derived from the Docker image tag it used, else "generic" for a plain Dockerfile/compose target. The reason column is the first clause of the real <code>blockers</code> entry the engine recorded -- see the JSON file itself (named after the CVE ID, in <code>binoracle_batch_reports/</code>) for the full blocker text, including any evidence gathered along the way.</p>
    <table>
      <thead><tr><th>CVE</th><th>Technology</th><th>Class</th><th>Status</th><th>Reason if not verified</th></tr></thead>
      <tbody>{full_trs}</tbody>
    </table>

  </main>
</div>"""
    return shell("CVE Results: bin0racle docs", "cve-results", body, lang_other=("ES", "cve-results-es.html"))


def cve_results_es_page():
    rows = _load_cve_results()
    total = len(rows)
    verified = sum(1 for r in rows if r["verified"])
    rate = round(100 * verified / total, 1) if total else 0.0

    class_trs = "\n".join(
        f'<tr><td><code>{cls}</code></td><td>{stats["total"]}</td>'
        f'<td>{stats["verified"]}</td>'
        f'<td>{round(100*stats["verified"]/stats["total"]) if stats["total"] else 0}%</td></tr>'
        for cls, stats in _cve_results_by_class(rows)
    )

    full_trs = "\n".join(
        f'<tr><td><code>{r["id"]}</code></td><td>{r["tech"] or "&mdash;"}</td>'
        f'<td><code>{r["vclass"]}</code></td>'
        + (f'<td class="cmp-yes">verificado</td><td>&mdash;</td></tr>' if r["verified"]
           else f'<td class="cmp-no">no verificado</td><td>{r["reason"] or "&mdash;"}</td></tr>')
        for r in rows
    )

    tax_rows = _cve_results_by_taxonomy(rows)
    not_verified_total = sum(n for _, n in tax_rows)
    tax_trs = "\n".join(
        f'<tr><td><code>{tax}</code></td>'
        f'<td>{_BLOCKER_TAXONOMY_LABELS_ES.get(tax, tax)}</td>'
        f'<td>{n}</td>'
        f'<td>{round(100*n/not_verified_total) if not_verified_total else 0}%</td></tr>'
        for tax, n in tax_rows
    )

    body = f"""
<div class="doc-layout">
  {wiki_sidebar("cve-results", "es")}
  <main class="doc-content">
    <h1 id="overview">Resultados de CVEs</h1>
    <p class="page-lead">Todas las investigaciones de CVEs intentadas por el motor, leídas directamente de <code>binoracle_batch_reports/*.json</code> en el momento de construir el sitio -- incluyendo las que no se confirmaron, con el motivo real. No es una lista seleccionada de éxitos.</p>

    <div class="doc-callout tip">
      <strong>Qué significa "verificado" aquí.</strong> Un CVE cuenta como verificado solo cuando el motor produjo un artefacto concreto en su propio laboratorio Docker efímero: datos extraídos para SQLi, código ejecutado para RCE, un marcador disparado para XSS, un recurso interno recuperado para SSRF, etc. -- nunca un código de estado HTTP o la propia confianza declarada del LLM por sí sola (ver la página de <a href="security-es.html">Modelo de seguridad</a>). "No verificado" es el resultado honesto por defecto para un CVE que el motor intentó y no pudo confirmar dentro de su presupuesto de tiempo; no significa que la vulnerabilidad sea falsa, solo que esta ejecución no produjo evidencia de ella.</p>
    </div>

    <div class="doc-metrics">
      <div class="doc-metric"><div class="metric-value">{total}</div><div class="metric-label">CVEs intentados</div></div>
      <div class="doc-metric"><div class="metric-value">{verified}</div><div class="metric-label">Verificados</div></div>
      <div class="doc-metric"><div class="metric-value">{rate}%</div><div class="metric-label">Tasa de verificación</div></div>
    </div>

    <h2 id="by-class">Por Clase de Vulnerabilidad</h2>
    <p>La clase de vulnerabilidad es la que asignó la propia hipótesis del LLM o el análisis del código fuente del motor para ese CVE -- algunas son amplias (<code>sqli</code>), otras más estrechas (<code>werkzeug-debug</code>); es una lectura directa de <code>llm_notes.vuln_class</code>, no una taxonomía elaborada a mano.</p>
    <table>
      <thead><tr><th>Clase</th><th>Intentados</th><th>Verificados</th><th>Tasa</th></tr></thead>
      <tbody>{class_trs}</tbody>
    </table>

    <h2 id="by-blocker">Por Categoría de Bloqueo</h2>
    <p>Una clasificación estructurada, de enum fijo, del <em>por qué</em> no se confirmó cada CVE no verificado -- <code>blocker_taxonomy</code>, derivada de señales que el motor ya calcula en otros puntos de su pipeline (estado de arranque del laboratorio, detección de auth-gate, éxito al descargar la fuente, agotamiento del bucle de reintento), nunca un motivo escrito a mano por CVE. Ver <code>classify_blocker_taxonomy()</code> en <code>workflows/cve_agent.py</code> para la lógica exacta. Este campo se añadió el 2026-12-06, así que los informes investigados antes de esa fecha caen en <code>unclassified</code> por construcción, no porque el motor no supiera clasificarlos -- el desglose siguiente será más informativo a medida que crezca el corpus a partir de ahora.</p>
    <table>
      <thead><tr><th>Categoría</th><th>Significado</th><th>Cantidad</th><th>% de no verificados</th></tr></thead>
      <tbody>{tax_trs}</tbody>
    </table>

    <h2 id="full-table">Listado Completo de CVEs</h2>
    <p>La tecnología es el campo <code>cms</code> del motor cuando está fijado, si no un nombre corto derivado del tag de la imagen Docker usada, si no "generic" para un objetivo con Dockerfile/compose simple. La columna de motivo es la primera cláusula de la entrada real de <code>blockers</code> que registró el motor -- consulta el propio fichero JSON (con el nombre del CVE, en <code>binoracle_batch_reports/</code>) para el texto completo del bloqueador, incluyendo cualquier evidencia reunida en el camino.</p>
    <table>
      <thead><tr><th>CVE</th><th>Tecnología</th><th>Clase</th><th>Estado</th><th>Motivo si no verificado</th></tr></thead>
      <tbody>{full_trs}</tbody>
    </table>

  </main>
</div>"""
    return shell("Resultados de CVEs: documentación bin0racle", "cve-results", body, lang_other=("EN", "cve-results.html"))


# ---------------------------------------------------------------------------
# Firmware Analysis page
# ---------------------------------------------------------------------------
def firmware_page():
    layers_svg = """<svg viewBox="0 0 500 280" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-height:280px;font-family:system-ui,sans-serif">
  <rect x="10" y="10" width="480" height="260" rx="10" fill="#161b22" stroke="#30363d"/>
  <rect x="30" y="30" width="440" height="40" rx="6" fill="#0d2847" stroke="#58a6ff"/>
  <text x="250" y="56" text-anchor="middle" fill="#58a6ff" font-size="13" font-weight="700">Application Layer (busybox, httpd, openvpn, daemons)</text>
  <rect x="30" y="80" width="440" height="40" rx="6" fill="#0d2847" stroke="#bc8cff"/>
  <text x="250" y="106" text-anchor="middle" fill="#bc8cff" font-size="13" font-weight="700">Filesystem (SquashFS / JFFS2 / CRAMFS)</text>
  <rect x="30" y="130" width="440" height="40" rx="6" fill="#0d2847" stroke="#d29922"/>
  <text x="250" y="156" text-anchor="middle" fill="#d29922" font-size="13" font-weight="700">Kernel (Linux uImage / zImage / vmlinuz)</text>
  <rect x="30" y="180" width="440" height="40" rx="6" fill="#0d2847" stroke="#3fb950"/>
  <text x="250" y="206" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="700">Bootloader (U-Boot / RedBoot / CFE)</text>
  <rect x="30" y="230" width="440" height="30" rx="6" fill="#161b22" stroke="#30363d"/>
  <text x="250" y="250" text-anchor="middle" fill="#8b949e" font-size="11">Flash / NAND / NOR: physical storage</text>
</svg>"""

    body = f"""
<div class="doc-layout">
{wiki_sidebar("firmware", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Firmware Analysis</h1>
  <p class="page-lead">bin0racle can analyse firmware images from IoT devices, routers, embedded systems and UEFI-based platforms. It detects the format, extracts the filesystem (or the UEFI volume), and statically scans the result for credentials, SUID binaries, exposed services and risky kernel configuration, before you hand any individual binary it finds to bin0racle's regular binary-RE tools.</p>

  <h2 id="layers">Firmware Layers</h2>
  <div style="margin:1.5rem 0;border:1px solid var(--brd);border-radius:var(--r);overflow:hidden;padding:1.5rem;background:var(--surf)">
    {layers_svg}
  </div>
  <p>A typical embedded Linux firmware image packages several layers: a bootloader, a compressed kernel, and a compressed root filesystem. bin0racle's <code>firmware</code> command works at the <strong>filesystem / volume layer</strong>: for Linux images it extracts the SquashFS or JFFS2 rootfs; for UEFI images (<code>.fd</code>/<code>.rom</code>/<code>.efi</code>) it parses the firmware volume directly.</p>

  <h2 id="extraction">Extraction</h2>
  <pre><code>binoracle firmware &lt;image&gt; [--out DIR]

Options:
  image                    Path to the firmware file (.fd/.efi/.rom/.bin, squashfs, etc.)
  --out DIR                Directory for extracted contents (default: auto temp dir)</code></pre>

  <p><code>analyze_firmware()</code> (<code>workflows/firmware.py</code>) detects the format from magic bytes and dispatches to the matching extractor:</p>
  <ol>
    <li><strong>UEFI firmware volume</strong> (<code>_FVH</code> magic) / <strong>UEFI module</strong> (PE32+ with an EFI subsystem): parsed with the <code>uefi_firmware</code> Python package when available, listing modules, protocols and SMM/SMI handlers.</li>
    <li><strong>SquashFS</strong>: extracted with <code>unsquashfs</code>.</li>
    <li><strong>JFFS2</strong>: extracted with <code>jefferson</code>.</li>
    <li><strong>uImage / gzip / xz / raw / Android boot</strong>: carved with <code>binwalk</code>, then any <code>squashfs-root</code>/<code>jffs2-root</code> found inside is scanned.</li>
    <li><strong>Bare ELF / PE</strong>: recorded as a single binary; bin0racle just points you at its own binary-RE commands for that file rather than re-implementing them here.</li>
  </ol>
  <p>Whichever path extracts a filesystem, the same rootfs scanner then runs over it (see below).</p>

  <div class="doc-callout warning">
    <strong>Requirement:</strong> extraction is <em>caller-supplied</em>: <code>unsquashfs</code> (squashfs-tools), <code>jefferson</code>, <code>binwalk</code> and the <code>uefi_firmware</code> Python package must be installed for their respective formats. A missing tool degrades that one extraction path rather than crashing the command.
  </div>

  <h2 id="analysis">Rootfs Scan</h2>
  <p>Once a filesystem is on disk, <code>_scan_rootfs()</code> walks it and reports:</p>
  <ul>
    <li><strong>Kernel / BusyBox version</strong>: read from the <code>Linux version</code> / <code>BusyBox v...</code> strings embedded in <code>vmlinuz</code> / <code>busybox</code>.</li>
    <li><strong>Exposed services</strong>: presence of known network daemons (telnetd, httpd, dropbear, …) by filename.</li>
    <li><strong>SUID binaries and world-writable files</strong>: by file mode bits.</li>
    <li><strong>Hardcoded credentials</strong>: pattern matches over small text/config files, and password hashes in <code>etc/passwd</code> / <code>etc/shadow</code>.</li>
    <li><strong>Debug interfaces</strong>: paths mentioning <code>telnetd</code>, <code>debug</code>, <code>uart</code>, <code>serial</code>, <code>jtag</code>.</li>
    <li><strong>Risky kernel config flags</strong>: e.g. <code>CONFIG_DEVMEM=y</code>, <code>CONFIG_KGDB=y</code>, a fully exposed <code>CONFIG_KALLSYMS_ALL=y</code> symbol table.</li>
  </ul>
  <p>For any individual ELF/PE the scan turns up and you want to go deeper on (checksec, static vulnerability hunting, decompilation, autopwn), hand that extracted path to bin0racle's regular binary-RE commands:</p>
  <pre><code># Scan a router's firmware image
binoracle firmware tplink_archer_c7.bin --out ./extracted

# Then analyse one extracted binary with the regular binary-RE commands
binoracle triage ./extracted/squashfs-root/usr/sbin/httpd
binoracle hunt ./extracted/squashfs-root/usr/sbin/httpd

# UEFI firmware volume
binoracle firmware bios_image.fd --out ./uefi_extracted</code></pre>

  <h2 id="mitigations">Mitigations in Embedded Systems</h2>
  <p>Embedded firmware often lacks modern exploit mitigations. <code>binoracle triage</code> on an individual extracted ELF reports:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Mitigation</th><th>What it means</th><th>Typical embedded status</th></tr></thead>
    <tbody>
      <tr><td>NX / DEP</td><td>Non-executable stack/heap</td><td>Often absent on MIPS/ARM32 without hardware support</td></tr>
      <tr><td>Stack canary</td><td>Detects stack overflows before return</td><td>Frequently absent in stripped embedded builds</td></tr>
      <tr><td>PIE / ASLR</td><td>Randomised base address</td><td>Often absent; fixed addresses make ROP chains reliable</td></tr>
      <tr><td>RELRO</td><td>Read-only GOT after relocation</td><td>Partial RELRO common; Full RELRO rare</td></tr>
    </tbody>
  </table></div>
  <p>When mitigations are absent, a stack overflow found by <code>hunt</code> in a binary with no NX, no canary and no ASLR is correspondingly easier to verify and exploit with <code>autopwn</code>.</p>

  <h2 id="use-cases">Use Cases</h2>
  <h3>Router hardcoded credentials</h3>
  <p>Many routers embed credentials or password hashes directly in their rootfs config files or <code>etc/passwd</code>/<code>etc/shadow</code>. bin0racle's rootfs scan flags these as <code>hardcoded_cred</code> findings without needing to disassemble anything.</p>

  <h3>MIPS/ARM buffer overflows in httpd</h3>
  <p>The most common vulnerability class in embedded web servers is an unchecked <code>strcpy</code> from a URL or CGI parameter into a stack buffer. Once <code>firmware</code> has extracted the daemon binary, <code>hunt</code> identifies this statically, and for x86/x64 test builds <code>autopwn</code> can symbolically verify it with angr.</p>

  <h3>UEFI firmware</h3>
  <p>For UEFI images, bin0racle surfaces SMM/SMI handlers and DXE/PEI modules so you know where to focus a deeper, manual UEFI-specific review: SMM handler bugs are a well-known high-impact class on these platforms.</p>

</main>
</div>"""
    return shell("Firmware Analysis: bin0racle docs", "firmware", body, lang_other=("ES", "firmware-es.html"))


def firmware_es_page():
    layers_svg = """<svg viewBox="0 0 500 280" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-height:280px;font-family:system-ui,sans-serif">
  <rect x="10" y="10" width="480" height="260" rx="10" fill="#161b22" stroke="#30363d"/>
  <rect x="30" y="30" width="440" height="40" rx="6" fill="#0d2847" stroke="#58a6ff"/>
  <text x="250" y="56" text-anchor="middle" fill="#58a6ff" font-size="13" font-weight="700">Capa de Aplicación (busybox, httpd, openvpn, daemons)</text>
  <rect x="30" y="80" width="440" height="40" rx="6" fill="#0d2847" stroke="#bc8cff"/>
  <text x="250" y="106" text-anchor="middle" fill="#bc8cff" font-size="13" font-weight="700">Sistema de Archivos (SquashFS / JFFS2 / CRAMFS)</text>
  <rect x="30" y="130" width="440" height="40" rx="6" fill="#0d2847" stroke="#d29922"/>
  <text x="250" y="156" text-anchor="middle" fill="#d29922" font-size="13" font-weight="700">Kernel (Linux uImage / zImage / vmlinuz)</text>
  <rect x="30" y="180" width="440" height="40" rx="6" fill="#0d2847" stroke="#3fb950"/>
  <text x="250" y="206" text-anchor="middle" fill="#3fb950" font-size="13" font-weight="700">Bootloader (U-Boot / RedBoot / CFE)</text>
  <rect x="30" y="230" width="440" height="30" rx="6" fill="#161b22" stroke="#30363d"/>
  <text x="250" y="250" text-anchor="middle" fill="#8b949e" font-size="11">Flash / NAND / NOR: almacenamiento físico</text>
</svg>"""

    body = f"""
<div class="doc-layout">
{wiki_sidebar("firmware", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Análisis de firmware</h1>
  <p class="page-lead">bin0racle puede analizar imágenes de firmware de dispositivos IoT, routers, sistemas embebidos y plataformas basadas en UEFI. Detecta el formato, extrae el sistema de archivos (o el volumen UEFI), y escanea estáticamente el resultado buscando credenciales, binarios SUID, servicios expuestos y configuración de kernel arriesgada, antes de que entregues cualquier binario individual que encuentre a las herramientas normales de RE de binarios de bin0racle.</p>

  <h2 id="layers">Capas del firmware</h2>
  <div style="margin:1.5rem 0;border:1px solid var(--brd);border-radius:var(--r);overflow:hidden;padding:1.5rem;background:var(--surf)">
    {layers_svg}
  </div>
  <p>Una imagen de firmware Linux embebido típica empaqueta varias capas: un bootloader, un kernel comprimido y un sistema de archivos raíz comprimido. El comando <code>firmware</code> de bin0racle trabaja a nivel de <strong>sistema de archivos / volumen</strong>: para imágenes Linux extrae el rootfs SquashFS o JFFS2; para imágenes UEFI (<code>.fd</code>/<code>.rom</code>/<code>.efi</code>) parsea directamente el volumen de firmware.</p>

  <h2 id="extraction">Extracción</h2>
  <pre><code>binoracle firmware &lt;imagen&gt; [--out DIR]

Opciones:
  imagen                    Ruta al archivo de firmware (.fd/.efi/.rom/.bin, squashfs, etc.)
  --out DIR                 Directorio para el contenido extraído (por defecto: directorio temporal)</code></pre>

  <p><code>analyze_firmware()</code> (<code>workflows/firmware.py</code>) detecta el formato a partir de los magic bytes y lo despacha al extractor correspondiente:</p>
  <ol>
    <li><strong>Volumen de firmware UEFI</strong> (magic <code>_FVH</code>) / <strong>módulo UEFI</strong> (PE32+ con subsistema EFI): parseado con el paquete Python <code>uefi_firmware</code> cuando está disponible, listando módulos, protocolos y handlers SMM/SMI.</li>
    <li><strong>SquashFS</strong>: extraído con <code>unsquashfs</code>.</li>
    <li><strong>JFFS2</strong>: extraído con <code>jefferson</code>.</li>
    <li><strong>uImage / gzip / xz / raw / Android boot</strong>: tallado con <code>binwalk</code>, y luego se escanea cualquier <code>squashfs-root</code>/<code>jffs2-root</code> encontrado dentro.</li>
    <li><strong>ELF / PE suelto</strong>: se registra como un único binario; bin0racle simplemente te remite a sus propios comandos de RE de binarios para ese archivo en lugar de reimplementarlos aquí.</li>
  </ol>
  <p>Sea cual sea la ruta que extraiga un sistema de archivos, el mismo escáner de rootfs corre después sobre él (ver abajo).</p>

  <div class="doc-callout warning">
    <strong>Requisito:</strong> la extracción es <em>caller-supplied</em>: <code>unsquashfs</code> (squashfs-tools), <code>jefferson</code>, <code>binwalk</code> y el paquete Python <code>uefi_firmware</code> deben estar instalados para sus respectivos formatos. Una herramienta ausente degrada solo esa ruta de extracción, no hace fallar el comando.
  </div>

  <h2 id="analysis">Escaneo del rootfs</h2>
  <p>Una vez que hay un sistema de archivos en disco, <code>_scan_rootfs()</code> lo recorre y reporta:</p>
  <ul>
    <li><strong>Versión de kernel / BusyBox</strong>: leída de las cadenas <code>Linux version</code> / <code>BusyBox v...</code> embebidas en <code>vmlinuz</code> / <code>busybox</code>.</li>
    <li><strong>Servicios expuestos</strong>: presencia de daemons de red conocidos (telnetd, httpd, dropbear, …) por nombre de archivo.</li>
    <li><strong>Binarios SUID y archivos escribibles por todos</strong>: según los bits de modo del archivo.</li>
    <li><strong>Credenciales hardcodeadas</strong>: coincidencias de patrones sobre archivos de texto/configuración pequeños, y hashes de contraseña en <code>etc/passwd</code> / <code>etc/shadow</code>.</li>
    <li><strong>Interfaces de debug</strong>: rutas que mencionan <code>telnetd</code>, <code>debug</code>, <code>uart</code>, <code>serial</code>, <code>jtag</code>.</li>
    <li><strong>Flags de configuración de kernel arriesgados</strong>: p. ej. <code>CONFIG_DEVMEM=y</code>, <code>CONFIG_KGDB=y</code>, una tabla de símbolos <code>CONFIG_KALLSYMS_ALL=y</code> completamente expuesta.</li>
  </ul>
  <p>Para cualquier ELF/PE individual que el escaneo encuentre y sobre el que quieras profundizar (checksec, caza estática de vulnerabilidades, decompilación, autopwn), entrega esa ruta extraída a los comandos normales de RE de binarios de bin0racle:</p>
  <pre><code># Escanear la imagen de firmware de un router
binoracle firmware tplink_archer_c7.bin --out ./extraido

# Luego analiza un binario extraído con los comandos normales de RE
binoracle triage ./extraido/squashfs-root/usr/sbin/httpd
binoracle hunt ./extraido/squashfs-root/usr/sbin/httpd

# Volumen de firmware UEFI
binoracle firmware bios_image.fd --out ./uefi_extraido</code></pre>

  <h2 id="mitigations">Mitigaciones en sistemas embebidos</h2>
  <p>El firmware embebido suele carecer de mitigaciones de explotación modernas. <code>binoracle triage</code> sobre un ELF extraído individual reporta:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Mitigación</th><th>Qué significa</th><th>Estado típico en embebidos</th></tr></thead>
    <tbody>
      <tr><td>NX / DEP</td><td>Pila/heap no ejecutables</td><td>Frecuentemente ausente en MIPS/ARM32 sin soporte de hardware</td></tr>
      <tr><td>Canary de pila</td><td>Detecta desbordamientos de pila antes del retorno</td><td>Frecuentemente ausente en builds embebidos sin símbolos</td></tr>
      <tr><td>PIE / ASLR</td><td>Dirección base aleatorizada</td><td>A menudo ausente; direcciones fijas hacen que las cadenas ROP sean fiables</td></tr>
      <tr><td>RELRO</td><td>GOT de solo lectura tras la relocación</td><td>Partial RELRO común; Full RELRO raro</td></tr>
    </tbody>
  </table></div>
  <p>Cuando las mitigaciones están ausentes, un desbordamiento de pila encontrado por <code>hunt</code> en un binario sin NX, sin canary y sin ASLR es correspondientemente más fácil de verificar y explotar con <code>autopwn</code>.</p>

  <h2 id="use-cases">Casos de uso</h2>
  <h3>Credenciales hardcodeadas en routers</h3>
  <p>Muchos routers embeben credenciales o hashes de contraseña directamente en sus archivos de configuración del rootfs o en <code>etc/passwd</code>/<code>etc/shadow</code>. El escaneo de rootfs de bin0racle marca estos como hallazgos <code>hardcoded_cred</code> sin necesidad de desensamblar nada.</p>

  <h3>Desbordamientos de buffer MIPS/ARM en httpd</h3>
  <p>La clase de vulnerabilidad más común en servidores web embebidos es un <code>strcpy</code> sin comprobar desde una URL o parámetro CGI hacia un buffer de pila. Una vez que <code>firmware</code> ha extraído el binario del daemon, <code>hunt</code> lo identifica estáticamente, y para builds de prueba x86/x64 <code>autopwn</code> puede verificarlo simbólicamente con angr.</p>

  <h3>Firmware UEFI</h3>
  <p>Para imágenes UEFI, bin0racle expone los handlers SMM/SMI y los módulos DXE/PEI para que sepas dónde enfocar una revisión manual más profunda, específica de UEFI: los bugs en handlers SMM son una clase de alto impacto bien conocida en estas plataformas.</p>

</main>
</div>"""
    return shell("Análisis de firmware: documentación bin0racle", "firmware", body, lang_other=("EN", "firmware.html"))


# ---------------------------------------------------------------------------
# Kernel Exploits page
# ---------------------------------------------------------------------------
def kernel_exploits_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("kernel-exploits", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Kernel Exploits</h1>
  <p class="page-lead">bin0racle's kernel exploit module generates exploit-development skeletons for common Linux kernel memory-corruption primitives (ret2usr, use-after-free in a driver, heap spray, kernel ROP, Dirty Pipe, io_uring misuse, and more), given a CVE ID or an explicit primitive choice.</p>

  <div class="doc-callout warning">
    <strong>Warning:</strong> Kernel exploitation is inherently dangerous. Always work in an isolated VM or container of your own. Never run kernel exploits on production systems. The generated skeletons are a starting point for manual exploit development against a target you already control: they are not a safe sandbox by themselves.
  </div>

  <h2 id="techniques">Primitive Catalogue</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>Primitive</th><th>Target</th><th>What bin0racle generates</th></tr></thead>
    <tbody>
      <tr><td>ret2usr</td><td>x86/x64: corrupt a kernel pointer to jump to user-space shellcode (optionally with SMEP/SMAP bypass via pivot or mprotect)</td><td>Hypothesis + C skeleton for a ret2usr PoC</td></tr>
      <tr><td>uaf_driver</td><td>cdev / character device ioctl path</td><td>Skeleton exploiting a use-after-free in a driver's ioctl handler</td></tr>
      <tr><td>heap_spray</td><td>kmalloc slab</td><td>Skeleton for a kmalloc slab spray to win a race or fill a freed slot</td></tr>
      <tr><td>rop_chain</td><td>Kernel ROP</td><td>Skeleton chaining commit_creds + prepare_kernel_cred</td></tr>
      <tr><td>dirty_pipe</td><td>Page-cache write-what-where</td><td>Skeleton implementing the CVE-2022-0847-style primitive</td></tr>
      <tr><td>io_uring</td><td>io_uring misuse</td><td>Skeleton for SQE injection / ring buffer overflow</td></tr>
      <tr><td>modprobe_path</td><td>Root via modprobe_path overwrite</td><td>Skeleton for overwriting modprobe_path to exec as root</td></tr>
      <tr><td>msg_msg</td><td>Cross-cache heap primitive</td><td>Skeleton for the msg_msg UAF/overflow primitive</td></tr>
      <tr><td>seq_operations</td><td>Cross-cache heap primitive</td><td>Skeleton for the seq_operations pointer-leak primitive</td></tr>
    </tbody>
  </table></div>
  <p style="font-size:.85rem;color:var(--muted)">Stack pivoting and SMEP/SMAP bypass are implementation details the generator folds into the <code>ret2usr</code> skeleton when relevant: they are not separate <code>--primitive</code> choices.</p>

  <h2 id="command">Command Reference</h2>
  <pre><code>binoracle kernel-exploit [CVE-ID] [--primitive PRIMITIVE]

Options:
  CVE-ID              Optional: the NVD description auto-selects the
                       primitive when given
  --primitive         Force a specific technique: ret2usr, uaf_driver,
                       heap_spray, rop_chain, modprobe_path, msg_msg,
                       seq_operations, dirty_pipe, io_uring</code></pre>
  <p>Unlike a binary analyser, this command does not take a <code>.ko</code> file or a kernel image as input, and it does not run radare2 or spin up a QEMU VM. Given a CVE ID or an explicit <code>--primitive</code>, it generates (from a built-in catalogue of known Linux kernel exploitation primitives) a hypothesis (what the primitive does, its preconditions and postconditions), a C exploit skeleton, and the build/run commands for it. The skeleton is a starting point for manual exploit development against a primitive you have already identified in a real kernel module or kernel-space binary: it does not itself discover the vulnerability in your target.</p>

  <h2 id="examples">Examples</h2>
  <pre><code># Auto-pick the primitive from the CVE's own description
binoracle kernel-exploit CVE-2022-0847

# Force a specific primitive directly, no CVE lookup
binoracle kernel-exploit --primitive uaf_driver
binoracle kernel-exploit --primitive dirty_pipe</code></pre>
  <p>For CVE-2022-0847 ("Dirty Pipe"), the CVE description matches the <code>dirty_pipe</code> primitive automatically; the command prints the hypothesis, the preconditions to check against your actual target kernel/driver, and a C skeleton implementing the page-cache write-what-where primitive for you to adapt.</p>

</main>
</div>"""
    return shell("Kernel Exploits: bin0racle docs", "kernel-exploits", body, lang_other=("ES", "kernel-exploits-es.html"))


def kernel_exploits_es_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("kernel-exploits", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Exploits de kernel</h1>
  <p class="page-lead">El módulo de exploits de kernel de bin0racle genera esqueletos de desarrollo de exploits para primitivas comunes de corrupción de memoria del kernel de Linux (ret2usr, use-after-free en un driver, heap spray, ROP de kernel, Dirty Pipe, mal uso de io_uring, y más), a partir de un CVE ID o de una primitiva explícita.</p>

  <div class="doc-callout warning">
    <strong>Advertencia:</strong> la explotación de kernel es inherentemente peligrosa. Trabaja siempre en una VM o contenedor aislado propio. Nunca ejecutes exploits de kernel en sistemas de producción. Los esqueletos generados son un punto de partida para el desarrollo manual del exploit contra un objetivo que ya controlas: no son, por sí mismos, un sandbox seguro.
  </div>

  <h2 id="techniques">Catálogo de primitivas</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>Primitiva</th><th>Objetivo</th><th>Qué genera bin0racle</th></tr></thead>
    <tbody>
      <tr><td>ret2usr</td><td>x86/x64: corrompe un puntero de kernel para saltar a shellcode en espacio de usuario (opcionalmente con bypass de SMEP/SMAP vía pivote o mprotect)</td><td>Hipótesis + esqueleto en C para un PoC ret2usr</td></tr>
      <tr><td>uaf_driver</td><td>Ruta ioctl de cdev / dispositivo de carácter</td><td>Esqueleto explotando un use-after-free en el handler ioctl de un driver</td></tr>
      <tr><td>heap_spray</td><td>Slab de kmalloc</td><td>Esqueleto para un spray de slab kmalloc que gana una carrera o rellena un slot liberado</td></tr>
      <tr><td>rop_chain</td><td>ROP de kernel</td><td>Esqueleto encadenando commit_creds + prepare_kernel_cred</td></tr>
      <tr><td>dirty_pipe</td><td>Write-what-where de la page-cache</td><td>Esqueleto implementando la primitiva al estilo CVE-2022-0847</td></tr>
      <tr><td>io_uring</td><td>Mal uso de io_uring</td><td>Esqueleto para inyección de SQE / desbordamiento de ring buffer</td></tr>
      <tr><td>modprobe_path</td><td>Root vía sobrescritura de modprobe_path</td><td>Esqueleto para sobrescribir modprobe_path y ejecutar como root</td></tr>
      <tr><td>msg_msg</td><td>Primitiva de heap cross-cache</td><td>Esqueleto para la primitiva UAF/overflow de msg_msg</td></tr>
      <tr><td>seq_operations</td><td>Primitiva de heap cross-cache</td><td>Esqueleto para la primitiva de fuga de puntero de seq_operations</td></tr>
    </tbody>
  </table></div>
  <p style="font-size:.85rem;color:var(--muted)">El stack pivoting y el bypass de SMEP/SMAP son detalles de implementación que el generador incorpora en el esqueleto de <code>ret2usr</code> cuando corresponde: no son opciones <code>--primitive</code> separadas.</p>

  <h2 id="command">Referencia de comandos</h2>
  <pre><code>binoracle kernel-exploit [CVE-ID] [--primitive PRIMITIVA]

Opciones:
  CVE-ID              Opcional: la descripción de NVD selecciona
                       automáticamente la primitiva si se indica
  --primitive         Fuerza una técnica concreta: ret2usr, uaf_driver,
                       heap_spray, rop_chain, modprobe_path, msg_msg,
                       seq_operations, dirty_pipe, io_uring</code></pre>
  <p>A diferencia de un analizador de binarios, este comando no recibe un archivo <code>.ko</code> ni una imagen de kernel como entrada, y no ejecuta radare2 ni levanta una VM QEMU. Dado un CVE ID o un <code>--primitive</code> explícito, genera (a partir de un catálogo integrado de primitivas conocidas de explotación del kernel de Linux) una hipótesis (qué hace la primitiva, sus precondiciones y postcondiciones), un esqueleto de exploit en C, y los comandos de build/ejecución para él. El esqueleto es un punto de partida para el desarrollo manual del exploit contra una primitiva que ya identificaste en un módulo de kernel real o un binario en espacio de kernel: no descubre por sí mismo la vulnerabilidad en tu objetivo.</p>

  <h2 id="examples">Ejemplos</h2>
  <pre><code># Selecciona automáticamente la primitiva a partir de la propia descripción del CVE
binoracle kernel-exploit CVE-2022-0847

# Fuerza una primitiva concreta directamente, sin consulta de CVE
binoracle kernel-exploit --primitive uaf_driver
binoracle kernel-exploit --primitive dirty_pipe</code></pre>
  <p>Para CVE-2022-0847 ("Dirty Pipe"), la descripción del CVE coincide automáticamente con la primitiva <code>dirty_pipe</code>; el comando imprime la hipótesis, las precondiciones a comprobar contra tu kernel/driver objetivo real, y un esqueleto en C que implementa la primitiva write-what-where de la page-cache para que la adaptes.</p>

</main>
</div>"""
    return shell("Exploits de kernel: documentación bin0racle", "kernel-exploits", body, lang_other=("EN", "kernel-exploits.html"))


# ---------------------------------------------------------------------------
# Fine-tuning / LoRA page
# ---------------------------------------------------------------------------
def finetune_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("finetune", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">LoRA Fine-tuning</h1>
  <p class="page-lead">bin0racle can generate a supervised fine-tuning (SFT) dataset from your own CVE investigations and binary analysis sessions, then fine-tune a local LLM with LoRA adapters, producing a model adapted to your specific technology stack and vulnerability classes.</p>

  <h2 id="architecture">LoRA Architecture</h2>
  <p>LoRA (Low-Rank Adaptation) adds a small number of trainable parameters to a frozen base model. Instead of updating all weights (which requires 40–80 GB of GPU RAM for a 7B model), LoRA injects trainable rank-decomposition matrices into the attention layers:</p>
  <pre><code>W' = W + BA   where B ∈ R^(d×r), A ∈ R^(r×k), r &lt;&lt; min(d,k)</code></pre>
  <p>At inference time the LoRA weights are merged with the base model: no extra latency. For security-focused fine-tuning, rank <code>r=8</code> or <code>r=16</code> is typically sufficient.</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Parameter</th><th>Typical value</th><th>Effect</th></tr></thead>
    <tbody>
      <tr><td><code>r</code> (rank)</td><td>8–16</td><td>Higher = more capacity, more GPU RAM</td></tr>
      <tr><td><code>alpha</code></td><td>16–32</td><td>Scaling factor (typically 2×rank)</td></tr>
      <tr><td>Target modules</td><td>q_proj, v_proj</td><td>Which attention matrices get LoRA</td></tr>
      <tr><td>Dropout</td><td>0.05</td><td>Regularisation</td></tr>
      <tr><td>Epochs</td><td>3–5</td><td>More = better fit, risk of overfitting on small datasets</td></tr>
      <tr><td>Learning rate</td><td>2e-4</td><td>Cosine schedule with warmup</td></tr>
    </tbody>
  </table></div>

  <h2 id="dataset">Dataset Generation</h2>
  <p>Every CVE investigation bin0racle completes (stored as a JSON report) is a potential training example. The <code>finetune</code> command converts a directory of completed investigation reports into ChatML-style SFT examples, plus a ready-to-run LoRA training script:</p>
  <pre><code>binoracle finetune --reports-dir binoracle_batch_reports --model Qwen/Qwen2.5-Coder-7B-Instruct --out ./lora_run</code></pre>
  <p>Each collected session becomes one or more training examples: a <strong>hypothesis example</strong> (system prompt + CVE description → target, trigger, attack plan) and a <strong>verdict example</strong> (system prompt + CVE + lab output → verification verdict).</p>

  <h2 id="command">finetune Command</h2>
  <pre><code>binoracle finetune [options]

Options:
  --reports-dir DIR    Directory of bin0racle JSON report files to include
  --model ID           HuggingFace model ID for the LoRA script
                        (default: Qwen/Qwen2.5-Coder-7B-Instruct)
  --out DIR            Output directory for train.jsonl, val.jsonl and
                        run_lora.py (default: current directory)</code></pre>
  <p>The command writes <code>train.jsonl</code>, <code>val.jsonl</code> and a <code>run_lora.py</code> training script to <code>--out</code>; running that script does the actual LoRA training (it is a generated, standalone script, not something the <code>bin0racle</code> CLI itself executes).</p>

  <h2 id="jsonl">JSONL Format</h2>
  <p><code>_example_to_jsonl()</code> writes a ChatML-style record: the format most fine-tuning frameworks that accept plain <code>messages</code> arrays (Axolotl, Unsloth, and the generated <code>run_lora.py</code> itself) can read directly:</p>
  <pre><code>// train.jsonl: one JSON object per line
{{
  "messages": [
    {{
      "role": "system",
      "content": "You are an expert offensive security researcher. Given a CVE identifier and its NVD description, generate a detailed exploit hypothesis: the vulnerability class, the attack vector, a proof-of-concept outline, and the likely impact. Be specific, technical and accurate. AUTHORIZED USE ONLY..."
    }},
    {{
      "role": "user",
      "content": "CVE-2024-1071: SQL injection in Ultimate Member WordPress plugin via the 'sorting' parameter.\\nVulnerability class: sqli\\nCVSS score: 9.8"
    }},
    {{
      "role": "assistant",
      "content": "Target: WordPress with Ultimate Member plugin &lt;= 2.8.3\\nTrigger: HTTP GET /wp-json/um/v1/account?sorting=... with SQL injection payload\\nClass: sqli (time-based blind)\\nAffected table: wp_users\\n..."
    }}
  ],
  "metadata": {{
    "cve_id": "CVE-2024-1071",
    "verified": true,
    "vuln_class": "sqli"
  }}
}}</code></pre>

  <h2 id="workflow">Full Workflow</h2>
  <p>A complete fine-tuning workflow from investigation to deployed model:</p>
  <pre><code># Step 1: Run several CVE investigations to build up a dataset
binoracle investigate CVE-2024-1071 --source wordpress
binoracle investigate CVE-2024-27956
binoracle investigate CVE-2023-23752
# ... run 20-50 investigations for a useful dataset

# Step 2: Convert the stored reports into a training dataset + LoRA script
binoracle finetune --reports-dir binoracle_batch_reports --model Qwen/Qwen2.5-Coder-7B-Instruct --out ./lora_run
# Output: ./lora_run/train.jsonl, val.jsonl, run_lora.py

# Step 3: Run the generated training script
python ./lora_run/run_lora.py
# This requires: a GPU with >=8 GB VRAM (or CPU with patience)
# Training takes ~30 min for 500 examples on a 7B model with one RTX 3080

# Step 4: Merge the LoRA adapter into the base model, then convert to GGUF for Ollama.
# These two steps are library functions in workflows/finetune.py (_merge_lora_to_base,
# convert_to_gguf), not yet wired to a `binoracle finetune --merge` CLI flag, so call
# them from Python for now:
python -c "
from binoracle.workflows.finetune import _merge_lora_to_base, convert_to_gguf
merged_dir, _ = _merge_lora_to_base('./lora_run/lora_output', 'Qwen/Qwen2.5-Coder-7B-Instruct', './lora_run')
convert_to_gguf(merged_dir, './lora_run')
"
# Output: ./lora_run/merged/ (HF checkpoint), then a .gguf file via llama.cpp's
# convert_hf_to_gguf.py + llama-quantize (requires a local llama.cpp checkout;
# set LLAMA_CPP_PATH to it)

# Step 5: Write a plain Ollama Modelfile pointing at the .gguf, then use it
echo 'FROM ./lora_run/merged.gguf' > Modelfile
ollama create binoracle-custom -f Modelfile
BINORACLE_MODEL=binoracle-custom:latest binoracle cve CVE-2024-1234 -o report.html</code></pre>

  <div class="doc-callout tip">
    <strong>GPU requirements:</strong> Training a 7B model with LoRA requires ~8 GB VRAM (quantised to 4-bit via bitsandbytes). Training a 13B model requires ~16 GB. Training a 34B model requires ~24 GB. CPU training is possible but very slow (~10× slower than GPU).
  </div>

</main>
</div>"""
    return shell("LoRA Fine-tuning: bin0racle docs", "finetune", body, lang_other=("ES", "finetune-es.html"))


def finetune_es_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("finetune", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Fine-tuning LoRA</h1>
  <p class="page-lead">bin0racle puede generar un dataset de fine-tuning supervisado (SFT) a partir de tus propias investigaciones de CVE y sesiones de análisis de binarios, y luego hacer fine-tuning de un LLM local con adaptadores LoRA, produciendo un modelo adaptado a tu stack tecnológico y clases de vulnerabilidad específicas.</p>

  <h2 id="architecture">Arquitectura LoRA</h2>
  <p>LoRA (Low-Rank Adaptation) añade un pequeño número de parámetros entrenables a un modelo base congelado. En lugar de actualizar todos los pesos (lo que requiere 40–80 GB de VRAM para un modelo de 7B), LoRA inyecta matrices de descomposición de rango entrenables en las capas de atención:</p>
  <pre><code>W' = W + BA   donde B ∈ R^(d×r), A ∈ R^(r×k), r &lt;&lt; min(d,k)</code></pre>
  <p>En tiempo de inferencia los pesos LoRA se fusionan con el modelo base: sin latencia extra. Para fine-tuning orientado a seguridad, un rango <code>r=8</code> o <code>r=16</code> suele ser suficiente.</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Parámetro</th><th>Valor típico</th><th>Efecto</th></tr></thead>
    <tbody>
      <tr><td><code>r</code> (rango)</td><td>8–16</td><td>Más alto = más capacidad, más VRAM</td></tr>
      <tr><td><code>alpha</code></td><td>16–32</td><td>Factor de escala (típicamente 2×rango)</td></tr>
      <tr><td>Módulos objetivo</td><td>q_proj, v_proj</td><td>Qué matrices de atención reciben LoRA</td></tr>
      <tr><td>Dropout</td><td>0.05</td><td>Regularización</td></tr>
      <tr><td>Épocas</td><td>3–5</td><td>Más = mejor ajuste, riesgo de overfitting en datasets pequeños</td></tr>
      <tr><td>Learning rate</td><td>2e-4</td><td>Schedule coseno con warmup</td></tr>
    </tbody>
  </table></div>

  <h2 id="dataset">Generación del dataset</h2>
  <p>Cada investigación de CVE que bin0racle completa (guardada como informe JSON) es un ejemplo de entrenamiento potencial. El comando <code>finetune</code> convierte un directorio de informes de investigación completados en ejemplos SFT al estilo ChatML, más un script de entrenamiento LoRA listo para ejecutar:</p>
  <pre><code>binoracle finetune --reports-dir binoracle_batch_reports --model Qwen/Qwen2.5-Coder-7B-Instruct --out ./lora_run</code></pre>
  <p>Cada sesión recogida se convierte en uno o más ejemplos de entrenamiento: un <strong>ejemplo de hipótesis</strong> (prompt de sistema + descripción del CVE → objetivo, disparador, plan de ataque) y, cuando aplica, un <strong>ejemplo de veredicto</strong> (prompt de sistema + CVE + salida del laboratorio → veredicto de verificación).</p>

  <h2 id="command">Comando finetune</h2>
  <pre><code>binoracle finetune [opciones]

Opciones:
  --reports-dir DIR    Directorio de archivos de informe JSON de bin0racle a incluir
  --model ID           ID de modelo de HuggingFace para el script LoRA
                        (por defecto: Qwen/Qwen2.5-Coder-7B-Instruct)
  --out DIR            Directorio de salida para train.jsonl, val.jsonl y
                        run_lora.py (por defecto: directorio actual)</code></pre>
  <p>El comando escribe <code>train.jsonl</code>, <code>val.jsonl</code> y un script de entrenamiento <code>run_lora.py</code> en <code>--out</code>; ejecutar ese script hace el entrenamiento LoRA real (es un script generado, independiente, no algo que la propia CLI de <code>bin0racle</code> ejecute).</p>

  <h2 id="jsonl">Formato JSONL</h2>
  <p><code>_example_to_jsonl()</code> escribe un registro al estilo ChatML: el formato que la mayoría de frameworks de fine-tuning que aceptan arrays <code>messages</code> planos (Axolotl, Unsloth, y el propio <code>run_lora.py</code> generado) pueden leer directamente:</p>
  <pre><code>// train.jsonl: un objeto JSON por línea
{{
  "messages": [
    {{
      "role": "system",
      "content": "You are an expert offensive security researcher. Given a CVE identifier and its NVD description, generate a detailed exploit hypothesis: the vulnerability class, the attack vector, a proof-of-concept outline, and the likely impact. Be specific, technical and accurate. AUTHORIZED USE ONLY..."
    }},
    {{
      "role": "user",
      "content": "CVE-2024-1071: SQL injection in Ultimate Member WordPress plugin via the 'sorting' parameter.\\nVulnerability class: sqli\\nCVSS score: 9.8"
    }},
    {{
      "role": "assistant",
      "content": "Target: WordPress with Ultimate Member plugin &lt;= 2.8.3\\nTrigger: HTTP GET /wp-json/um/v1/account?sorting=... with SQL injection payload\\nClass: sqli (time-based blind)\\nAffected table: wp_users\\n..."
    }}
  ],
  "metadata": {{
    "cve_id": "CVE-2024-1071",
    "verified": true,
    "vuln_class": "sqli"
  }}
}}</code></pre>
  <p>El prompt de sistema real está en inglés (<code>_SYSTEM_PROMPT</code> en <code>workflows/finetune.py</code>) tal como se muestra arriba: bin0racle no lo traduce al generar el dataset.</p>

  <h2 id="workflow">Flujo completo</h2>
  <p>Un flujo de fine-tuning completo desde la investigación hasta el modelo desplegado:</p>
  <pre><code># Paso 1: ejecuta varias investigaciones de CVE para construir un dataset
binoracle investigate CVE-2024-1071 --source wordpress
binoracle investigate CVE-2024-27956
binoracle investigate CVE-2023-23752
# ... ejecuta 20-50 investigaciones para un dataset útil

# Paso 2: convierte los informes guardados en un dataset de entrenamiento + script LoRA
binoracle finetune --reports-dir binoracle_batch_reports --model Qwen/Qwen2.5-Coder-7B-Instruct --out ./lora_run
# Salida: ./lora_run/train.jsonl, val.jsonl, run_lora.py

# Paso 3: ejecuta el script de entrenamiento generado
python ./lora_run/run_lora.py
# Esto requiere: una GPU con >=8 GB de VRAM (o CPU con paciencia)
# El entrenamiento tarda ~30 min para 500 ejemplos en un modelo de 7B con una RTX 3080

# Paso 4: fusiona el adaptador LoRA con el modelo base, y convierte a GGUF para Ollama.
# Estos dos pasos son funciones de librería en workflows/finetune.py (_merge_lora_to_base,
# convert_to_gguf), todavía no están conectadas a un flag `binoracle finetune --merge`
# de la CLI, así que llámalas desde Python por ahora:
python -c "
from binoracle.workflows.finetune import _merge_lora_to_base, convert_to_gguf
merged_dir, _ = _merge_lora_to_base('./lora_run/lora_output', 'Qwen/Qwen2.5-Coder-7B-Instruct', './lora_run')
convert_to_gguf(merged_dir, './lora_run')
"
# Salida: ./lora_run/merged/ (checkpoint HF), luego un archivo .gguf vía el conversor
# convert_hf_to_gguf.py + llama-quantize de llama.cpp (requiere un checkout local de
# llama.cpp; fija LLAMA_CPP_PATH apuntando a él)

# Paso 5: escribe un Modelfile de Ollama normal apuntando al .gguf, y úsalo
echo 'FROM ./lora_run/merged.gguf' > Modelfile
ollama create binoracle-custom -f Modelfile
BINORACLE_MODEL=binoracle-custom:latest binoracle cve CVE-2024-1234 -o report.html</code></pre>

  <div class="doc-callout tip">
    <strong>Requisitos de GPU:</strong> entrenar un modelo de 7B con LoRA requiere ~8 GB de VRAM (cuantizado a 4-bit vía bitsandbytes). Entrenar un modelo de 13B requiere ~16 GB. Entrenar un modelo de 34B requiere ~24 GB. El entrenamiento en CPU es posible pero muy lento (~10× más lento que en GPU).
  </div>

</main>
</div>"""
    return shell("Fine-tuning LoRA: documentación bin0racle", "finetune", body, lang_other=("EN", "finetune.html"))


# ---------------------------------------------------------------------------
# MCP Tools Reference page
# ---------------------------------------------------------------------------
def mcp_tools_page():
    tools = [
        ("triage", "binary: str", "Grounded binary facts: architecture, mitigations (NX/PIE/canary/RELRO), symbols, attack surface. Read-only, no model."),
        ("hunt", "binary: str", "Searches for vulnerability hypotheses and verifies them against oracles (grounding); returns findings with evidence."),
        ("primitives", "binary: str", "Reasons about the likely exploitation primitive (overflow, format string, UAF, write-what-where) from the binary's grounded facts."),
        ("analyze_chains", "binary: str, verify?: bool", "Scores viable exploit chains against the binary's actual mitigations; with verify=true, confirms them by sandboxed execution."),
        ("rop_arsenal", "binary: str", "Best ROP gadget per argument register, syscall, stack pivot, write-what-where, and one_gadget for a static libc (ELF x86)."),
        ("autopwn", "binary: str, run?: bool", "Autonomous orchestrator: observes the binary's defenses, picks a technique, builds the exploit, and verifies it by sandboxed execution."),
        ("decompile_native", "binary: str, func?: str", "Decompiles a native binary (ELF/PE/Mach-O) to C pseudocode via a caller-supplied Ghidra headless install."),
        ("open_binary", "binary: str, label?: str", "Opens a native-analysis session: registers the binary, warms the radare2 cache, returns a session handle for later calls."),
        ("identify_artifact", "binary: str", "Detects the format of any file (ELF/core/Mach-O/PE·.NET/WASM/SQLite/APK/HAR/Go) and routes it to the matching reader."),
        ("investigate_cve", "cve_id: str, source?: str, endpoint?: str, lang?: str, budget_s?: number", "Autonomously investigates a single CVE end to end: LLM hypothesis, public-PoC lookup, real source code when available, and sandboxed Docker verification — the core autonomous-research loop, the same one <code>binoracle investigate</code> runs."),
        ("scan", "source_dir: str, cve_ids?: list[str], base_url?: str", "Static scan of a source-code directory: pattern-based vulnerability findings, OSV.dev dependency audit, and concrete test strategies (curl commands, expected response) for any CVE IDs given."),
        ("cve_chain", "cves: list[str], out_dir?: str", "Runs a multi-CVE chain (e.g. web RCE → local privesc → persistence), investigating each CVE in sequence and writing per-CVE HTML reports."),
        ("kernel_exploit_chain", "cve_id: str, primitive?: str", "Generates a kernel exploit chain (ret2usr, UAF driver, heap spray, ROP, Dirty Pipe, io_uring...) with hypothesis, pre/postconditions and a C skeleton."),
        ("firmware_analyze", "image_path: str, out_dir?: str", "Analyses a firmware image (SquashFS/JFFS2, UEFI, uImage/zImage): extracts the filesystem and flags credentials, SUID binaries, exposed services."),
        ("finetune_dataset", "reports_dir?: str, model_id?: str, out_dir?: str", "Exports the session's CVE investigations as a ChatML-style JSONL dataset plus a ready-to-run LoRA training script."),
        ("kb_search", "query: str, k?: int", "Queries bin0racle's exploitation knowledge base (RAG): cheat sheets, methodology and verified playbooks."),
    ]
    rows = ""
    for name, params, desc in tools:
        rows += f'<tr><td><code>{name}</code></td><td><code style="font-size:.8em">{params}</code></td><td>{desc}</td></tr>\n'

    body = f"""
<div class="doc-layout">
{wiki_sidebar("mcp-tools", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">MCP Tools Reference</h1>
  <p class="page-lead">bin0racle exposes every capability as an MCP (Model Context Protocol) tool. Connect Claude Desktop, VS Code with Continue, Zed, or any MCP-compatible client to run bin0racle's full exploit research pipeline from within your AI assistant.</p>

  <h2 id="setup">Setup</h2>
  <p>Start the MCP server:</p>
  <pre><code>binoracle mcp</code></pre>
  <p>The server communicates over <strong>stdio</strong> and implements the <a href="https://modelcontextprotocol.io" target="_blank" rel="noopener">MCP specification</a> directly, over JSON-RPC 2.0 and with no dependency on any external MCP package. No network port is opened: the client process spawns bin0racle as a subprocess and communicates via stdin/stdout pipes.</p>

  <h2 id="claude-desktop">Claude Desktop</h2>
  <p>Add bin0racle to <code>~/.claude/claude_desktop_config.json</code>:</p>
  <pre><code>{{
  "mcpServers": {{
    "binoracle": {{
      "command": "binoracle",
      "args": ["mcp"],
      "env": {{
        "BINORACLE_BACKEND": "ollama",
        "BINORACLE_MODEL": "qwen2.5-coder:7b"
      }}
    }}
  }}
}}</code></pre>
  <p>Restart Claude Desktop. You will see bin0racle's tools appear in the tool picker. You can now ask Claude things like:</p>
  <ul>
    <li>"Investigate CVE-2024-1071 and give me the HTML report"</li>
    <li>"Triage the binary at /path/to/binary and find vulnerabilities"</li>
    <li>"Decompile the main function of /tmp/challenge"</li>
    <li>"Analyse this firmware image: /tmp/router.bin"</li>
    <li>"Investigate this CVE chain: CVE-2024-1071 and CVE-2024-27956"</li>
  </ul>

  <h2 id="vscode">VS Code (Continue)</h2>
  <p>Add to <code>~/.continue/config.json</code>:</p>
  <pre><code>{{
  "mcpServers": [
    {{
      "name": "binoracle",
      "command": "binoracle",
      "args": ["mcp"]
    }}
  ]
}}</code></pre>
  <p>After adding it, Continue will auto-discover all binoracle tools. Use <code>@binoracle</code> in the Continue chat to scope tool calls.</p>

  <h2 id="tools-list">Tools Reference</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>Tool</th><th>Parameters</th><th>Description</th></tr></thead>
    <tbody>{rows}</tbody>
  </table></div>

  <h2 id="scan-internals">How <code>scan</code> Finds Vulnerabilities</h2>
  <p><code>scan</code> is the one tool in the table above that runs entirely offline, with no LLM call and no network request against a target: it wraps <code>UniversalEngine.full_analysis()</code> (<code>workflows/engine.py</code>, ~3,350 lines), which combines a regex-based static scanner with an NVD/OSV-backed CVE profiler. "Pattern-based" means exactly that: <code>VulnerabilityIntelligence.scan_for_vulnerabilities()</code> walks every <code>.php</code>/<code>.py</code>/<code>.js</code>/<code>.ts</code>/<code>.java</code>/<code>.rb</code>/<code>.go</code>/<code>.rs</code> file (capped at 500 by default, skipping <code>node_modules</code>, <code>vendor</code>, <code>.git</code>, and build output) and runs four independent regex-based detection modes against each one:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Mode</th><th>What it looks for</th><th>Confidence</th></tr></thead>
    <tbody>
      <tr><td><strong>Auth-before-check</strong></td><td>An auth/session/JWT-setting call (<code>wp_set_auth_cookie</code>, <code>session['user']=</code>, <code>jwt.sign(</code>...) whose regex match <strong>starts before</strong> the matching role/permission check in the same file &mdash; a textbook "logged in but never actually authorized" ordering bug.</td><td>0.88</td></tr>
      <tr><td><strong>Public endpoint</strong></td><td>A route registered with no auth guard: WordPress REST routes with <code>permission_callback</code> set to <code>__return_true</code> or an inline <code>function(){{ return true; }}</code>, an unguarded Flask <code>@app.route</code> with no <code>@login_required</code> in the next few lines, or a Spring <code>@PostMapping</code>/<code>@GetMapping</code> with no <code>@PreAuthorize</code>/<code>@Secured</code>. For WordPress it also tries to reconstruct the actual route path (<code>/wp-json/&lt;namespace&gt;/&lt;path&gt;</code> or the AJAX <code>admin-ajax.php?action=</code> form) from nearby <code>register_rest_route</code>/<code>add_action</code> calls.</td><td>0.72</td></tr>
      <tr><td><strong>Sink without mitigation</strong></td><td>16 built-in sink patterns across PHP/Python/JS covering SQLi (string-concatenated queries, Python f-string/<code>%</code>-formatted <code>cursor.execute</code>), XSS (unescaped <code>echo $_GET</code>, JS <code>innerHTML</code> assignment), command injection (<code>system()</code>/<code>exec()</code> on request data, <code>subprocess</code> with <code>shell=True</code>), path traversal, PHP/Python deserialization, SSRF, unrestricted file upload, and weak crypto (MD5/SHA1 passwords, <code>rand()</code> for tokens/CSRF). A hit only becomes a finding if the corresponding mitigation pattern (<code>escapeshellarg</code>, <code>htmlspecialchars</code>, a parameterized <code>?</code> placeholder, <code>realpath</code>, ...) is <strong>absent from a 600-character window</strong> around the sink &mdash; a real-but-nearby sanitizer suppresses the finding instead of producing a false positive.</td><td>0.75</td></tr>
      <tr><td><strong>Hardcoded secret</strong></td><td>A literal credential, API key, DB connection string, or PEM private key, matched by pattern (OpenAI <code>sk-</code>, GitHub <code>ghp_</code>, Stripe <code>pk_live_</code>, Slack <code>xox*</code> tokens, <code>user:pass@</code> connection strings, <code>-----BEGIN ... PRIVATE KEY-----</code>). Matches containing <code>example</code>/<code>placeholder</code>/<code>your_</code>/<code>xxx</code>/<code>todo</code>/<code>changeme</code>/<code>test</code>/<code>dummy</code>/<code>fake</code>/<code>localhost</code>/<code>sample</code> are discarded as obvious non-secrets, and the reported snippet redacts the actual secret value.</td><td>0.65</td></tr>
    </tbody>
  </table></div>
  <p>Findings are deduplicated by <code>vuln_class + location</code> (keeping the higher-confidence hit) and sorted by confidence descending. None of this is an LLM judgment call &mdash; it's the same kind of linear regex/window matching a linter uses, so it inherits a linter's limitations: it will miss anything routed through a helper function, a framework-level auto-escaping layer the regex doesn't know about, or any sink spread across more lines than its mitigation window covers. Treat <code>scan</code> findings as leads to confirm, not as verified vulnerabilities &mdash; nothing from this path is ever marked <code>verified=True</code> the way a Docker-sandboxed <code>verify_generic_*</code> run is (see <a href="architecture.html#web-verify">Architecture: Generic Web Vulnerability Verification</a>).</p>
  <p>Beyond the source scan, <code>full_analysis()</code> also inventories the project's declared dependencies and batch-queries <a href="https://osv.dev" target="_blank" rel="noopener">OSV.dev</a>'s <code>/v1/querybatch</code> endpoint (one HTTP call covering every resolvable package/version pair, mapped to OSV's own ecosystem names for npm, PyPI, Packagist, RubyGems, crates.io, Go, and Maven) for known-vulnerable versions, then builds a <code>CveProfile</code> per CVE ID you passed in (or synthesizes one from the highest-confidence scan finding if you passed none) and expands each into an ordered list of concrete <code>TestStep</code>s &mdash; a human-readable action, a runnable <code>curl</code> command against <code>base_url</code>, and what a successful hit looks like &mdash; which is the "concrete test strategies" the tool description refers to.</p>

  <h2 id="examples">Examples</h2>
  <h3>Ask Claude to chain two CVEs</h3>
  <p>In Claude Desktop, with bin0racle connected:</p>
  <pre><code>User: Investigate CVE-2024-1071 and CVE-2024-27956 as a chain and
       save the per-CVE reports to /tmp/chain/

Claude: [calls cve_chain(cves=["CVE-2024-1071", "CVE-2024-27956"], out_dir="/tmp/chain")]
        CVE-2024-1071 (SQLi, Ultimate Member) gives an authenticated session;
        CVE-2024-27956 (WP-Automatic RCE) uses that session for admin-level
        file write. Combined impact: unauthenticated RCE. Reports written to
        /tmp/chain/CVE-2024-1071.html and /tmp/chain/CVE-2024-27956.html.</code></pre>

  <h3>Binary analysis in Claude Desktop</h3>
  <pre><code>User: There's a binary at /tmp/challenge. Find vulnerabilities and
       give me an exploit strategy.

Claude: [calls triage(binary="/tmp/challenge")]
        [calls hunt(binary="/tmp/challenge")]
        [calls decompile_native(binary="/tmp/challenge", func="main")]
        [calls autopwn(binary="/tmp/challenge")]

        I found a stack-based buffer overflow in main() at offset 0x104.
        No canary, no PIE, NX enabled.
        Strategy: ret2plt → leak libc → ret2libc for shell.
        autopwn verified it by execution in the sandbox. Here's the script: ...</code></pre>

  <h3>Firmware analysis via MCP</h3>
  <pre><code>User: Analyse this IoT firmware: /tmp/firmware.bin

Claude: [calls firmware_analyze(image_path="/tmp/firmware.bin")]
        Found 3 binaries of interest: httpd, utelnetd, miniupnpd
        httpd (MIPS32, no NX, no canary):
          - strcpy overflow in CGI parameter handler (HIGH)
          - hardcoded admin:admin credential in .rodata (HIGH)
        utelnetd: telnet enabled with no auth (CRITICAL)
        miniupnpd: format string in AddPortMapping handler (HIGH)</code></pre>

  <div class="doc-callout">
    <strong>Note:</strong> All file paths in MCP tool calls must be absolute paths accessible to the bin0racle server process. If bin0racle is running in a container or VM, paths must be accessible inside that environment.
  </div>

</main>
</div>"""
    return shell("MCP Tools Reference: bin0racle docs", "mcp-tools", body, lang_other=("ES", "mcp-tools-es.html"))


def mcp_tools_es_page():
    tools = [
        ("triage", "binary: str", "Hechos fundamentados del binario: arquitectura, mitigaciones (NX/PIE/canary/RELRO), símbolos, superficie de ataque. Solo lectura, sin modelo."),
        ("hunt", "binary: str", "Busca hipótesis de vulnerabilidad y las verifica contra oráculos (grounding); devuelve hallazgos con su evidencia."),
        ("primitives", "binary: str", "Razona sobre la primitiva de explotación probable (overflow, format string, UAF, write-what-where) a partir de los hechos fundamentados del binario."),
        ("analyze_chains", "binary: str, verify?: bool", "Puntúa las cadenas de explotación viables según las defensas reales del binario; con verify=true las confirma por ejecución en sandbox."),
        ("rop_arsenal", "binary: str", "Mejor gadget ROP por registro de argumento, syscall, pivote de stack, write-what-where, y one_gadget para una libc estática (ELF x86)."),
        ("autopwn", "binary: str, run?: bool", "Orquestador autónomo: observa las defensas del binario, elige una técnica, construye el exploit y lo verifica por ejecución en sandbox."),
        ("decompile_native", "binary: str, func?: str", "Decompila un binario nativo (ELF/PE/Mach-O) a pseudocódigo C vía una instalación headless de Ghidra aportada por el llamador."),
        ("open_binary", "binary: str, label?: str", "Abre una sesión de análisis nativo: registra el binario, precalienta la cache de radare2, y devuelve un handle de sesión para llamadas posteriores."),
        ("identify_artifact", "binary: str", "Detecta el formato de cualquier archivo (ELF/core/Mach-O/PE·.NET/WASM/SQLite/APK/HAR/Go) y lo enruta al lector correspondiente."),
        ("investigate_cve", "cve_id: str, source?: str, endpoint?: str, lang?: str, budget_s?: number", "Investiga autónomamente una sola CVE de principio a fin: hipótesis del LLM, búsqueda de PoC público, código fuente real cuando está disponible, y verificación en sandbox Docker — el bucle central de investigación autónoma, el mismo que ejecuta <code>binoracle investigate</code>."),
        ("scan", "source_dir: str, cve_ids?: list[str], base_url?: str", "Escaneo estático de un directorio de código fuente: hallazgos de vulnerabilidad por patrón, auditoría de dependencias vía OSV.dev, y estrategias de prueba concretas (comandos curl, respuesta esperada) para los CVE IDs indicados."),
        ("cve_chain", "cves: list[str], out_dir?: str", "Ejecuta una cadena multi-CVE (p. ej. RCE web → privesc local → persistencia), investigando cada CVE en secuencia y escribiendo un informe HTML por CVE."),
        ("kernel_exploit_chain", "cve_id: str, primitive?: str", "Genera una cadena de exploit de kernel (ret2usr, UAF en driver, heap spray, ROP, Dirty Pipe, io_uring...) con hipótesis, pre/postcondiciones y un esqueleto en C."),
        ("firmware_analyze", "image_path: str, out_dir?: str", "Analiza una imagen de firmware (SquashFS/JFFS2, UEFI, uImage/zImage): extrae el sistema de archivos y marca credenciales, binarios SUID, servicios expuestos."),
        ("finetune_dataset", "reports_dir?: str, model_id?: str, out_dir?: str", "Exporta las investigaciones de CVE de la sesión como un dataset JSONL al estilo ChatML más un script de entrenamiento LoRA listo para ejecutar."),
        ("kb_search", "query: str, k?: int", "Consulta la base de conocimiento de explotación (RAG) de bin0racle: cheat sheets, metodología y playbooks verificados."),
    ]
    rows = ""
    for name, params, desc in tools:
        rows += f'<tr><td><code>{name}</code></td><td><code style="font-size:.8em">{params}</code></td><td>{desc}</td></tr>\n'

    body = f"""
<div class="doc-layout">
{wiki_sidebar("mcp-tools", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Referencia de herramientas MCP</h1>
  <p class="page-lead">bin0racle expone cada capacidad como una herramienta MCP (Model Context Protocol). Conecta Claude Desktop, VS Code con Continue, Zed, o cualquier cliente compatible con MCP para ejecutar el pipeline completo de investigación de exploits de bin0racle desde tu asistente de IA.</p>

  <h2 id="setup">Configuración</h2>
  <p>Arranca el servidor MCP:</p>
  <pre><code>binoracle mcp</code></pre>
  <p>El servidor se comunica por <strong>stdio</strong> e implementa la <a href="https://modelcontextprotocol.io" target="_blank" rel="noopener">especificación MCP</a> directamente, sobre JSON-RPC 2.0 y sin dependencia de ningún paquete MCP externo. No se abre ningún puerto de red: el proceso cliente lanza bin0racle como subproceso y se comunica vía stdin/stdout.</p>

  <h2 id="claude-desktop">Claude Desktop</h2>
  <p>Añade bin0racle a <code>~/.claude/claude_desktop_config.json</code>:</p>
  <pre><code>{{
  "mcpServers": {{
    "binoracle": {{
      "command": "binoracle",
      "args": ["mcp"],
      "env": {{
        "BINORACLE_BACKEND": "ollama",
        "BINORACLE_MODEL": "qwen2.5-coder:7b"
      }}
    }}
  }}
}}</code></pre>
  <p>Reinicia Claude Desktop. Verás aparecer las herramientas de bin0racle en el selector de herramientas. Ahora puedes pedirle a Claude cosas como:</p>
  <ul>
    <li>"Investiga la CVE-2024-1071 y dame el informe HTML"</li>
    <li>"Haz triage del binario en /ruta/al/binario y busca vulnerabilidades"</li>
    <li>"Decompila la función main de /tmp/challenge"</li>
    <li>"Analiza este firmware: /tmp/router.bin"</li>
    <li>"Investiga esta cadena de CVEs: CVE-2024-1071 y CVE-2024-27956"</li>
  </ul>

  <h2 id="vscode">VS Code (Continue)</h2>
  <p>Añade a <code>~/.continue/config.json</code>:</p>
  <pre><code>{{
  "mcpServers": [
    {{
      "name": "binoracle",
      "command": "binoracle",
      "args": ["mcp"]
    }}
  ]
}}</code></pre>
  <p>Tras añadirlo, Continue descubrirá automáticamente todas las herramientas de bin0racle. Usa <code>@binoracle</code> en el chat de Continue para acotar las llamadas a herramientas.</p>

  <h2 id="tools-list">Referencia de herramientas</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>Herramienta</th><th>Parámetros</th><th>Descripción</th></tr></thead>
    <tbody>{rows}</tbody>
  </table></div>

  <h2 id="scan-internals">Cómo Encuentra Vulnerabilidades <code>scan</code></h2>
  <p><code>scan</code> es la única herramienta de la tabla anterior que se ejecuta enteramente sin conexión, sin ninguna llamada al LLM ni petición de red contra un objetivo: envuelve <code>UniversalEngine.full_analysis()</code> (<code>workflows/engine.py</code>, ~3.350 líneas), que combina un escáner estático basado en expresiones regulares con un generador de perfiles de CVE respaldado por NVD/OSV. "Por patrón" significa exactamente eso: <code>VulnerabilityIntelligence.scan_for_vulnerabilities()</code> recorre cada archivo <code>.php</code>/<code>.py</code>/<code>.js</code>/<code>.ts</code>/<code>.java</code>/<code>.rb</code>/<code>.go</code>/<code>.rs</code> (con un tope de 500 por defecto, saltándose <code>node_modules</code>, <code>vendor</code>, <code>.git</code>, y las salidas de build) y ejecuta cuatro modos de detección independientes basados en regex sobre cada uno:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Modo</th><th>Qué busca</th><th>Confianza</th></tr></thead>
    <tbody>
      <tr><td><strong>Auth antes de la comprobación</strong></td><td>Una llamada que fija auth/sesión/JWT (<code>wp_set_auth_cookie</code>, <code>session['user']=</code>, <code>jwt.sign(</code>...) cuya coincidencia regex <strong>empieza antes</strong> que la comprobación de rol/permiso correspondiente en el mismo archivo &mdash; el error de orden clásico "ya está logueado pero nunca se autoriza de verdad".</td><td>0.88</td></tr>
      <tr><td><strong>Endpoint público</strong></td><td>Una ruta registrada sin guarda de autenticación: rutas REST de WordPress con <code>permission_callback</code> fijado a <code>__return_true</code> o a una función inline <code>function(){{ return true; }}</code>, una ruta <code>@app.route</code> de Flask sin <code>@login_required</code> en las líneas siguientes, o un <code>@PostMapping</code>/<code>@GetMapping</code> de Spring sin <code>@PreAuthorize</code>/<code>@Secured</code>. Para WordPress intenta además reconstruir la ruta real (<code>/wp-json/&lt;namespace&gt;/&lt;path&gt;</code>, o la forma AJAX <code>admin-ajax.php?action=</code>) a partir de llamadas cercanas a <code>register_rest_route</code>/<code>add_action</code>.</td><td>0.72</td></tr>
      <tr><td><strong>Sink sin mitigación</strong></td><td>16 patrones de sink integrados en PHP/Python/JS que cubren SQLi (queries con concatenación de strings, <code>cursor.execute</code> de Python con f-string o formateo <code>%</code>), XSS (<code>echo $_GET</code> sin escapar, asignación a <code>innerHTML</code> en JS), inyección de comandos (<code>system()</code>/<code>exec()</code> sobre datos de la petición, <code>subprocess</code> con <code>shell=True</code>), path traversal, deserialización en PHP/Python, SSRF, subida de ficheros sin restricción, y criptografía débil (contraseñas con MD5/SHA1, <code>rand()</code> para tokens/CSRF). Una coincidencia solo se convierte en hallazgo si el patrón de mitigación correspondiente (<code>escapeshellarg</code>, <code>htmlspecialchars</code>, un placeholder parametrizado <code>?</code>, <code>realpath</code>, ...) está <strong>ausente en una ventana de 600 caracteres</strong> alrededor del sink &mdash; un saneador real cercano suprime el hallazgo en vez de producir un falso positivo.</td><td>0.75</td></tr>
      <tr><td><strong>Secreto hardcodeado</strong></td><td>Una credencial, API key, cadena de conexión a BD, o clave privada PEM literal, detectada por patrón (<code>sk-</code> de OpenAI, <code>ghp_</code> de GitHub, <code>pk_live_</code> de Stripe, tokens <code>xox*</code> de Slack, cadenas de conexión <code>usuario:clave@</code>, <code>-----BEGIN ... PRIVATE KEY-----</code>). Las coincidencias que contienen <code>example</code>/<code>placeholder</code>/<code>your_</code>/<code>xxx</code>/<code>todo</code>/<code>changeme</code>/<code>test</code>/<code>dummy</code>/<code>fake</code>/<code>localhost</code>/<code>sample</code> se descartan por ser evidentemente falsos secretos, y el fragmento reportado redacta el valor real.</td><td>0.65</td></tr>
    </tbody>
  </table></div>
  <p>Los hallazgos se deduplican por <code>vuln_class + location</code> (quedándose con la coincidencia de mayor confianza) y se ordenan por confianza descendente. Nada de esto es un juicio del LLM &mdash; es el mismo tipo de coincidencia regex/ventana que usa un linter, así que hereda sus limitaciones: se le escapa cualquier cosa enrutada a través de una función auxiliar, una capa de auto-escapado a nivel de framework que la regex no conoce, o cualquier sink repartido en más líneas de las que cubre su ventana de mitigación. Trata los hallazgos de <code>scan</code> como pistas por confirmar, no como vulnerabilidades verificadas &mdash; nada de esta vía se marca jamás <code>verified=True</code> como sí ocurre con una ejecución en sandbox Docker de <code>verify_generic_*</code> (ver <a href="architecture-es.html#web-verify">Arquitectura: Verificación Genérica de Vulnerabilidades Web</a>).</p>
  <p>Más allá del escaneo de código, <code>full_analysis()</code> también inventaría las dependencias declaradas del proyecto y consulta en batch el endpoint <code>/v1/querybatch</code> de <a href="https://osv.dev" target="_blank" rel="noopener">OSV.dev</a> (una sola llamada HTTP que cubre cada par paquete/versión resoluble, mapeado a los nombres de ecosistema propios de OSV para npm, PyPI, Packagist, RubyGems, crates.io, Go y Maven) en busca de versiones con vulnerabilidades conocidas, luego construye un <code>CveProfile</code> por cada CVE ID que le pases (o sintetiza uno a partir del hallazgo de mayor confianza del escaneo si no pasaste ninguno) y expande cada uno en una lista ordenada de <code>TestStep</code>s concretos &mdash; una acción legible, un comando <code>curl</code> ejecutable contra <code>base_url</code>, y qué aspecto tiene un acierto &mdash; que es a lo que se refiere la descripción de la herramienta con "estrategias de prueba concretas".</p>

  <h2 id="examples">Ejemplos</h2>
  <h3>Pedirle a Claude que encadene dos CVEs</h3>
  <p>En Claude Desktop, con bin0racle conectado:</p>
  <pre><code>Usuario: Investiga CVE-2024-1071 y CVE-2024-27956 como una cadena y
         guarda los informes por CVE en /tmp/chain/

Claude: [llama a cve_chain(cves=["CVE-2024-1071", "CVE-2024-27956"], out_dir="/tmp/chain")]
        CVE-2024-1071 (SQLi, Ultimate Member) da una sesión autenticada;
        CVE-2024-27956 (RCE de WP-Automatic) usa esa sesión para escritura
        de archivos a nivel admin. Impacto combinado: RCE no autenticado.
        Informes escritos en /tmp/chain/CVE-2024-1071.html y
        /tmp/chain/CVE-2024-27956.html.</code></pre>

  <h3>Análisis de binarios en Claude Desktop</h3>
  <pre><code>Usuario: Hay un binario en /tmp/challenge. Encuentra vulnerabilidades
         y dame una estrategia de exploit.

Claude: [llama a triage(binary="/tmp/challenge")]
        [llama a hunt(binary="/tmp/challenge")]
        [llama a decompile_native(binary="/tmp/challenge", func="main")]
        [llama a autopwn(binary="/tmp/challenge")]

        Encontré un desbordamiento de pila en main() en el offset 0x104.
        Sin canary, sin PIE, NX activado.
        Estrategia: ret2plt → fuga de libc → ret2libc para shell.
        autopwn lo verificó por ejecución en el sandbox. Aquí está el script: ...</code></pre>

  <h3>Análisis de firmware vía MCP</h3>
  <pre><code>Usuario: Analiza este firmware IoT: /tmp/firmware.bin

Claude: [llama a firmware_analyze(image_path="/tmp/firmware.bin")]
        Encontré 3 binarios de interés: httpd, utelnetd, miniupnpd
        httpd (MIPS32, sin NX, sin canary):
          - desbordamiento strcpy en el handler de parámetros CGI (ALTO)
          - credencial admin:admin hardcodeada en .rodata (ALTO)
        utelnetd: telnet habilitado sin autenticación (CRÍTICO)
        miniupnpd: format string en el handler AddPortMapping (ALTO)</code></pre>

  <div class="doc-callout">
    <strong>Nota:</strong> todas las rutas de archivo en las llamadas a herramientas MCP deben ser rutas absolutas accesibles al proceso del servidor bin0racle. Si bin0racle corre dentro de un contenedor o VM, las rutas deben ser accesibles dentro de ese entorno.
  </div>

</main>
</div>"""
    return shell("Referencia de herramientas MCP: documentación bin0racle", "mcp-tools", body, lang_other=("EN", "mcp-tools.html"))


def web_ui_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("web-ui", "en")}
<main class="doc-content">
<h1 id="overview">Web UI</h1>
<p class="page-lead">A full visual interface for every bin0racle capability. No terminal needed. Output streams live via Server-Sent Events as investigations run.</p>

<h2 id="start">Starting the UI</h2>
<pre><code># default port 8000
binoracle web

# custom port
binoracle web --port 9090</code></pre>
<p>Then open <strong>http://localhost:8000</strong>. The page reconnects automatically if the server restarts.</p>

<h2 id="exploit-dev">Exploit Dev</h2>
<p>Type a CVE ID (e.g. <code>CVE-2024-1071</code>) into the input bar and press <strong>Run</strong>. The engine runs the full autonomous pipeline:</p>
<pre class="doc-pipeline"> CVE ID input
   │
   ├── NVD lookup ────── CVSS score, description, affected version
   ├── LLM hypothesis ── vulnerability class, endpoint, payload
   ├── Code analysis ─── source download, sink/source tracing
   ├── Docker lab ─────── ephemeral WordPress / app container
   ├── PoC execution ──── Playwright screenshots at each step
   └── Report ──────────  CVSS badge, evidence, PDF export</pre>

<p>The <strong>phase tracker</strong> shows progress across all stages. When the run finishes the Report tab populates automatically and the <strong>Export PDF</strong> button becomes active.</p>

<h3>Export PDF</h3>
<p>Click <strong>Export PDF</strong> in the top bar to download a complete A4 PDF of the report: dark theme, embedded screenshots, step-by-step evidence. No print dialog appears; the file saves directly.</p>
<div class="doc-callout tip">
  <strong>Tip.</strong> The PDF is generated server-side by Playwright. It includes all screenshots that appear in the Report tab at the moment you click the button.
</div>

<h2 id="binary-lab">Binary Lab</h2>
<p>Drag and drop any binary (ELF, PE, APK, Mach-O, WASM, JAR, .NET, Go, Rust, firmware, HAR, SQLite, EVM, JS, core dump) or use the Browse button. After upload the file is identified automatically. The lab has two sub-panels:</p>

<h3>Exploit Development</h3>
<table>
<thead><tr><th>Group</th><th>Tools</th></tr></thead>
<tbody>
<tr><td><strong>Exploitation</strong></td><td><code>gadgets</code> <code>arsenal</code> <code>rop</code> <code>shellcode</code> <code>fmtstring</code> <code>primitives</code> <code>autopoc</code> <code>autopwn</code></td></tr>
<tr><td><strong>Fuzzing</strong></td><td><code>fuzz</code> <code>exploit-skeleton</code> <code>cve-corpus</code></td></tr>
<tr><td><strong>Utilities</strong></td><td><code>cyclic</code> (pattern generation) · <code>shellcode</code> (arch selector) · <code>kernel-exploit</code> (technique), no file required</td></tr>
</tbody>
</table>

<h3>Binary Analysis</h3>
<table>
<thead><tr><th>Group</th><th>Tools</th></tr></thead>
<tbody>
<tr><td><strong>Static Analysis</strong></td><td><code>identify</code> <code>elf</code> <code>pe</code> <code>macho</code> <code>apk</code> <code>java</code> <code>wasm</code> <code>dotnet</code> <code>go</code> <code>rust</code> <code>firmware</code> <code>har</code> <code>sqlite</code> <code>evm</code> <code>asar</code> <code>plist</code> <code>js</code> <code>rawshellcode</code> <code>core</code> <code>jeb</code></td></tr>
<tr><td><strong>Deep Analysis</strong></td><td><code>secrets</code> <code>funcid</code> <code>analyze</code> <code>explain</code> <code>audit</code> <code>heap</code> <code>triage</code> <code>hunt</code></td></tr>
</tbody>
</table>
<p>All output streams live to the terminal at the bottom of the lab. The active sub-panel button is underlined in cyan.</p>

<h2 id="all-tools">Tabs reference</h2>
<table>
<thead><tr><th>Tab</th><th>Purpose</th></tr></thead>
<tbody>
<tr><td><strong>Live Log</strong></td><td>Real-time streaming output from any running job</td></tr>
<tr><td><strong>Report</strong></td><td>Investigation report: CVSS, phases, evidence, PDF export</td></tr>
<tr><td><strong>Evidence</strong></td><td>All collected evidence with copy-to-clipboard</td></tr>
<tr><td><strong>Screenshots</strong></td><td>Playwright screenshots captured at each step</td></tr>
<tr><td><strong>Binary Lab</strong></td><td>Upload + Exploit Dev / Analysis panels</td></tr>
</tbody>
</table>
</main>
</div>"""
    return shell("Web UI Reference: bin0racle docs", "web-ui", body, lang_other=("ES", "web-ui-es.html"))


def web_ui_es_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("web-ui", "es")}
<main class="doc-content">
<h1 id="overview">Interfaz web</h1>
<p class="page-lead">Una interfaz visual completa para cada capacidad de bin0racle. Sin necesidad de terminal. La salida se transmite en vivo vía Server-Sent Events mientras corren las investigaciones.</p>

<h2 id="start">Arrancar la Interfaz</h2>
<pre><code># puerto por defecto 8000
binoracle web

# puerto personalizado
binoracle web --port 9090</code></pre>
<p>Luego abre <strong>http://localhost:8000</strong>. La página se reconecta automáticamente si el servidor se reinicia.</p>

<h2 id="exploit-dev">Exploit Dev</h2>
<p>Escribe un CVE ID (p. ej. <code>CVE-2024-1071</code>) en la barra de entrada y pulsa <strong>Run</strong>. El motor ejecuta el pipeline autónomo completo:</p>
<pre class="doc-pipeline"> Entrada de CVE ID
   │
   ├── Consulta NVD ──────── puntuación CVSS, descripción, versión afectada
   ├── Hipótesis del LLM ──── clase de vulnerabilidad, endpoint, payload
   ├── Análisis de código ─── descarga de fuente, trazado de sink/source
   ├── Laboratorio Docker ─── contenedor efímero de WordPress / app
   ├── Ejecución del PoC ──── capturas de Playwright en cada paso
   └── Informe ────────────  badge de CVSS, evidencia, exportación a PDF</pre>

<p>El <strong>rastreador de fases</strong> muestra el progreso a través de todas las etapas. Cuando la ejecución termina, la pestaña Report se rellena automáticamente y el botón <strong>Export PDF</strong> se activa.</p>

<h3>Exportar a PDF</h3>
<p>Haz clic en <strong>Export PDF</strong> en la barra superior para descargar un PDF A4 completo del informe: tema oscuro, capturas embebidas, evidencia paso a paso. No aparece ningún diálogo de impresión; el archivo se guarda directamente.</p>
<div class="doc-callout tip">
  <strong>Consejo.</strong> El PDF se genera en el servidor con Playwright. Incluye todas las capturas que aparecen en la pestaña Report en el momento en que pulsas el botón.
</div>

<h2 id="binary-lab">Laboratorio de binarios</h2>
<p>Arrastra y suelta cualquier binario (ELF, PE, APK, Mach-O, WASM, JAR, .NET, Go, Rust, firmware, HAR, SQLite, EVM, JS, core dump) o usa el botón Browse. Tras subirlo, el archivo se identifica automáticamente. El laboratorio tiene dos subpaneles:</p>

<h3>Exploit Development</h3>
<table>
<thead><tr><th>Grupo</th><th>Herramientas</th></tr></thead>
<tbody>
<tr><td><strong>Explotación</strong></td><td><code>gadgets</code> <code>arsenal</code> <code>rop</code> <code>shellcode</code> <code>fmtstring</code> <code>primitives</code> <code>autopoc</code> <code>autopwn</code></td></tr>
<tr><td><strong>Fuzzing</strong></td><td><code>fuzz</code> <code>exploit-skeleton</code> <code>cve-corpus</code></td></tr>
<tr><td><strong>Utilidades</strong></td><td><code>cyclic</code> (generación de patrones) · <code>shellcode</code> (selector de arquitectura) · <code>kernel-exploit</code> (técnica), sin archivo requerido</td></tr>
</tbody>
</table>

<h3>Binary Analysis</h3>
<table>
<thead><tr><th>Grupo</th><th>Herramientas</th></tr></thead>
<tbody>
<tr><td><strong>Análisis Estático</strong></td><td><code>identify</code> <code>elf</code> <code>pe</code> <code>macho</code> <code>apk</code> <code>java</code> <code>wasm</code> <code>dotnet</code> <code>go</code> <code>rust</code> <code>firmware</code> <code>har</code> <code>sqlite</code> <code>evm</code> <code>asar</code> <code>plist</code> <code>js</code> <code>rawshellcode</code> <code>core</code> <code>jeb</code></td></tr>
<tr><td><strong>Análisis Profundo</strong></td><td><code>secrets</code> <code>funcid</code> <code>analyze</code> <code>explain</code> <code>audit</code> <code>heap</code> <code>triage</code> <code>hunt</code></td></tr>
</tbody>
</table>
<p>Toda la salida se transmite en vivo a la terminal del fondo del laboratorio. El botón del subpanel activo se subraya en cian.</p>

<h2 id="all-tools">Referencia de pestañas</h2>
<table>
<thead><tr><th>Pestaña</th><th>Propósito</th></tr></thead>
<tbody>
<tr><td><strong>Live Log</strong></td><td>Salida en streaming en tiempo real de cualquier tarea en curso</td></tr>
<tr><td><strong>Report</strong></td><td>Informe de investigación: CVSS, fases, evidencia, exportación a PDF</td></tr>
<tr><td><strong>Evidence</strong></td><td>Toda la evidencia recogida con copia al portapapeles</td></tr>
<tr><td><strong>Screenshots</strong></td><td>Capturas de Playwright tomadas en cada paso</td></tr>
<tr><td><strong>Binary Lab</strong></td><td>Subida de archivo + paneles Exploit Dev / Análisis</td></tr>
</tbody>
</table>
</main>
</div>"""
    return shell("Interfaz Web: documentación bin0racle", "web-ui", body, lang_other=("EN", "web-ui.html"))


# ---------------------------------------------------------------------------
# Security model page
# ---------------------------------------------------------------------------
def security_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("security", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Security Model</h1>
  <p class="page-lead">bin0racle is an offensive security research tool: it builds and runs real exploits. This page covers what is actually isolated, what "verified" actually means, what data it touches, where its CVE intelligence comes from, and the boundary of what it is designed to be used against — each claim below is grounded in the code that implements it, not a generic policy statement.</p>

  <h2 id="isolation">Lab Isolation</h2>
  <p>Every dynamic verification step — reproducing a CVE's PoC against a real application, or running a binary exploit — happens inside an ephemeral Docker container, never on the host and never against the live system a CVE was originally reported against.</p>
  <ul>
    <li><strong>Web/CMS CVEs</strong> (WordPress, Drupal, Joomla, Ghost, Strapi, Directus, ...): the matching verifier module (<code>wpverify.py</code>, <code>drupalverify.py</code>, <code>joomlaverify.py</code>, ...) builds a full stack (app + database) on its own Docker network created fresh for the investigation and torn down afterward — the app under test never shares the host's network.</li>
    <li><strong>Generic HTTP-class CVEs and CLI tools</strong> (<code>genericverify.py</code>, <code>cliverify.py</code>): the actual exploit attempt runs in a container started with <code>--network none</code> — no network access at all, not even to the host — plus <code>--memory</code> and <code>--pids-limit</code> caps, so a runaway or fork-bombing PoC can't affect anything outside its own container.</li>
    <li><strong>Binary exploitation</strong> (<code>binaryverify.py</code>, <code>autoheap.py</code>, <code>autofuzz.py</code>, the <code>binoracle-pwn</code> image): the same pattern — <code>--network none</code>, memory/pids limits. One narrow, deliberate exception: the pwntools exploit-driver runner (<code>_sandbox.py</code>) relaxes the container's seccomp profile (<code>--security-opt seccomp=unconfined</code>) because ptrace-based exploitation genuinely needs syscalls a default Docker seccomp profile blocks. Network isolation and the resource caps still apply — this only widens which syscalls are allowed, not what the container can reach.</li>
  </ul>
  <p>When Docker itself isn't installed, <code>_sandbox.py</code> falls back to OS-level isolation instead of silently claiming something was verified when it wasn't: a rootless network namespace via <code>unshare -rn</code> (no network reachability, the same guarantee as <code>--network none</code>, degrading to <code>unshare -n</code> or no network isolation at all if the host can't give it), ASLR disabled via <code>setarch -R</code>, and CPU/memory/process-count/file-size <code>rlimit</code> caps applied through <code>preexec_fn</code>. This fallback is weaker than a container — no filesystem or PID namespace — and the module's own docstring says so explicitly: Docker stays the preferred, default path, and every verification result records which engine actually ran it (<code>docker</code> or <code>native</code>) so a report never hides which isolation level backed its evidence.</p>
  <p>Containers, networks, and volumes are removed after each attempt (<code>teardown()</code> methods wrapped in <code>finally</code> blocks across the verifier modules), and a separate sweep, <code>cleanup_stale_lab_containers()</code>, removes anything left behind by a crashed run past an age threshold — a crash mid-investigation doesn't accumulate containers indefinitely.</p>

  <div class="doc-callout info">
    <strong>The one real runtime gate on an arbitrary remote target.</strong> Almost nothing in binoracle accepts an arbitrary live URL to attack — the CVE pipelines always build their own disposable lab from a package source (a WordPress.org/Drupal.org slug, a git URL, a .zip). The one command that does take a remote URL, <code>binoracle phpestate --url ...</code> (a passive PHP-version fingerprint: a single GET request, reading only standard headers/cookies a server already sends any visitor, never a crafted path or payload), refuses to send even that one request unless the operator also passes <code>--authorized</code>; without it, the function returns immediately without building or sending anything (<code>phpestate.py:fingerprint_php_remote</code>). This is the one place in the codebase where "authorized use only" is a runtime check rather than text in a disclaimer.
  </div>

  <h2 id="no-false-positives">No False Positives by Construction</h2>
  <p>A CVE investigation ends in one of three distinct states, which <code>report_generator.py</code> is careful to keep separate rather than collapsing into a single yes/no:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Status</th><th>Meaning</th></tr></thead>
    <tbody>
      <tr><td><strong>VERIFIED</strong></td><td>the PoC was actually reproduced inside an isolated Docker sandbox; the report's <code>verified_evidence</code> (e.g. screenshots, response diffs) backs the claim</td></tr>
      <tr><td><strong>ATTEMPTED, NOT CONFIRMED</strong></td><td>a dynamic lab ran, but it didn't produce definitive evidence either way</td></tr>
      <tr><td><strong>NOT DYNAMICALLY VERIFIED</strong></td><td>no lab ran at all — static analysis / LLM hypothesis only (for example, Docker wasn't available)</td></tr>
    </tbody>
  </table></div>
  <p><code>verified = True</code> is only ever set from the result of a real lab run against the isolated container described above — never from the LLM's own stated confidence, and never from pattern-matching a PoC's description. This is an engineering discipline the project actively enforces, not a mathematical guarantee: several concrete false-positive bugs (a confirm-string that matched regardless of whether the exploit actually worked, a header-bypass heuristic that over-triggered on ordinary browser requests) were found and fixed in this project's own history — see <a href="troubleshooting.html#engine">Troubleshooting → Engine / Verification</a> for the specific bugs and fixes. Treat any "verified" result carrying a low-confidence or inconsistent evidence field with the same suspicion this project's own maintainers do.</p>

  <h2 id="data-local">Data Handling &amp; Local-First by Default</h2>
  <p>The default configuration runs entirely on your own machine: the LLM backend is a local <a href="https://ollama.com" target="_blank" rel="noopener">Ollama</a> instance serving <code>qwen2.5-coder</code> over its own OpenAI-compatible wire format at <code>127.0.0.1:11434</code> — no request leaves the machine. The backend is also configurable (<code>BINORACLE_BACKEND</code> / <code>BINORACLE_BASE_URL</code>): if you explicitly point it at a cloud endpoint — an OpenAI-compatible API, or <code>BINORACLE_BACKEND=anthropic</code> with the optional <code>anthropic</code> extra installed — and supply your own API key, bin0racle will use it. That is configuration the operator opts into; it is never the default, and nothing bin0racle ships with calls a paid API on its own.</p>
  <p>Everything written to disk stays local, and none of it is uploaded anywhere by bin0racle itself:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Path</th><th>Contents</th></tr></thead>
    <tbody>
      <tr><td><code>~/.cache/binoracle/</code></td><td>Cached public lookups (NVD, EPSS, OSV, CISA KEV responses) and engine learning state — <code>cve_lessons.json</code>, <code>confidence_calibration.json</code>, <code>cve_similarity.json</code>, <code>retry_queue.json</code>, <code>cve_seen.json</code>, <code>docker_tags.json</code></td></tr>
      <tr><td><code>~/.binoracle/</code></td><td><code>reports/*.md</code> (generated reports), <code>history/</code> and <code>uploads/</code> (web UI), <code>cve_state.db</code> (SQLite investigation job tracker), <code>repair_memory.db</code></td></tr>
      <tr><td><code>~/.config/binoracle/</code></td><td><code>ywh_scope.json</code> — an optional, purely local bug-bounty program scope filter; it only decides which CVEs the engine bothers investigating, and is never sent anywhere</td></tr>
    </tbody>
  </table></div>
  <p>The one opt-in exception to "nothing leaves the machine": setting <code>BINORACLE_TELEGRAM_TOKEN</code> and <code>BINORACLE_TELEGRAM_CHAT_ID</code> makes a batch run send a short cycle summary to a Telegram bot you control. Left unset — the default — nothing is sent.</p>

  <h2 id="cve-intel">Public CVE Intelligence Sources</h2>
  <p>CVE research pulls from several free, public vulnerability-intelligence feeds — every one of them a read-only GET request, with no API key, no account, and no payment involved:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Source</th><th>Used for</th></tr></thead>
    <tbody>
      <tr><td>NVD (<code>services.nvd.nist.gov</code>)</td><td>Primary CVE record: description, CVSS, affected versions</td></tr>
      <tr><td>OSV.dev (Google)</td><td>Structured vulnerability data, affected version ranges</td></tr>
      <tr><td>GitHub Advisories / GraphQL API</td><td>GHSA records, linked patch commits</td></tr>
      <tr><td>EPSS (<code>api.first.org</code>)</td><td>Exploit prediction score</td></tr>
      <tr><td>CISA KEV</td><td>Known-exploited-in-the-wild flag</td></tr>
      <tr><td>WPScan Vulnerability DB, Patchstack, Wordfence Threat Intel</td><td>WordPress-specific CVE detail: affected function, vulnerable parameter</td></tr>
      <tr><td>vulners.com, Exploit-DB</td><td>Aggregated references and public PoC links</td></tr>
      <tr><td>WordPress.org, npm, PyPI, RubyGems, Maven, Drupal.org</td><td>Package registries — version metadata, not vulnerability data</td></tr>
    </tbody>
  </table></div>
  <p>This is the full outbound network surface of the CVE research pipeline. Everything past this point — reproducing a PoC, running an exploit — happens inside the isolated lab described above, never against the public internet.</p>

  <h2 id="authorized-use">Authorized Use Only</h2>
  <p>The phrase <strong>"SOLO USO AUTORIZADO"</strong> (authorized use only) appears across the offensive modules — <code>cve_chain.py</code>, <code>kernel_exploit.py</code>, <code>firmware.py</code>, <code>libfuzzer_corpus.py</code>, <code>finetune.py</code>, <code>poc_pipeline.py</code> — and in the MCP server's own tool descriptions (<code>mcp_server.py</code>), both as a module docstring and embedded directly into generated reports and exploit skeletons.</p>
  <div class="doc-callout warning">
    <strong>What this actually covers.</strong> bin0racle's real target surface, by how the tool is actually built: ephemeral Docker containers you provision locally (every CVE web/CMS verifier), binaries/kernels/firmware you already own and run in your own VM or container, and CTF/lab environments. It is not built to — and in the CVE pipeline does not — scan or attack an arbitrary live third party over the internet without you first feeding it a target: a package source, a binary, a Docker image. The disclaimer text itself is advisory, written into every generated report and exploit skeleton as a reminder of intended scope; the one place that backs it with an actual runtime check is the <code>phpestate --url</code> gate described above. Treat every other "authorized use" notice in this project for what it is: a statement of intended scope, not a technical lock — staying inside it is on you.
  </div>

</main>
</div>"""
    return shell("Security Model: bin0racle docs", "security", body, lang_other=("ES", "security-es.html"))


def security_es_page():
    body = f"""
<div class="doc-layout">
{wiki_sidebar("security", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Modelo de seguridad</h1>
  <p class="page-lead">bin0racle es una herramienta de investigación de seguridad ofensiva: construye y ejecuta exploits reales. Esta página explica qué está realmente aislado, qué significa de verdad "verificado", qué datos toca, de dónde viene su inteligencia de CVEs, y el límite de contra qué está pensado usarse — cada afirmación está respaldada por el código que la implementa, no es una declaración de política genérica.</p>

  <h2 id="isolation">Aislamiento de los Laboratorios</h2>
  <p>Cada paso de verificación dinámica —reproducir el PoC de un CVE contra una aplicación real, o ejecutar un exploit de binario— ocurre dentro de un contenedor Docker efímero, nunca en el host y nunca contra el sistema real contra el que se reportó originalmente el CVE.</p>
  <ul>
    <li><strong>CVEs de web/CMS</strong> (WordPress, Drupal, Joomla, Ghost, Strapi, Directus, ...): el módulo verificador correspondiente (<code>wpverify.py</code>, <code>drupalverify.py</code>, <code>joomlaverify.py</code>, ...) construye una pila completa (app + base de datos) en su propia red Docker, creada de nuevo para cada investigación y destruida al terminar — la app bajo prueba nunca comparte la red del host.</li>
    <li><strong>CVEs genéricos de clase HTTP y herramientas CLI</strong> (<code>genericverify.py</code>, <code>cliverify.py</code>): el intento de exploit real corre en un contenedor arrancado con <code>--network none</code> — sin acceso a red en absoluto, ni siquiera al host — más límites de <code>--memory</code> y <code>--pids-limit</code>, de modo que un PoC descontrolado o que haga fork-bombing no puede afectar nada fuera de su propio contenedor.</li>
    <li><strong>Explotación de binarios</strong> (<code>binaryverify.py</code>, <code>autoheap.py</code>, <code>autofuzz.py</code>, la imagen <code>binoracle-pwn</code>): el mismo patrón — <code>--network none</code>, límites de memoria/pids. Una excepción estrecha y deliberada: el runner de drivers de exploit con pwntools (<code>_sandbox.py</code>) relaja el perfil seccomp del contenedor (<code>--security-opt seccomp=unconfined</code>) porque la explotación basada en ptrace de verdad necesita syscalls que el perfil seccomp por defecto de Docker bloquea. El aislamiento de red y los límites de recursos siguen aplicando — esto solo amplía qué syscalls se permiten, no a qué puede llegar el contenedor.</li>
  </ul>
  <p>Cuando Docker mismo no está instalado, <code>_sandbox.py</code> recurre a aislamiento a nivel de sistema operativo en vez de afirmar en silencio que algo se verificó cuando no fue así: un namespace de red sin privilegios vía <code>unshare -rn</code> (sin alcance de red, la misma garantía que <code>--network none</code>, degradando a <code>unshare -n</code> o a ningún aislamiento de red si el host no puede darlo), ASLR desactivado vía <code>setarch -R</code>, y límites de <code>rlimit</code> de CPU/memoria/número de procesos/tamaño de fichero aplicados mediante <code>preexec_fn</code>. Este fallback es más débil que un contenedor —sin namespace de filesystem ni de PID— y el propio docstring del módulo lo dice explícitamente: Docker sigue siendo la vía preferida y por defecto, y cada resultado de verificación registra qué motor lo ejecutó de verdad (<code>docker</code> o <code>native</code>) para que un informe nunca oculte qué nivel de aislamiento respaldó su evidencia.</p>
  <p>Los contenedores, redes y volúmenes se eliminan tras cada intento (métodos <code>teardown()</code> envueltos en bloques <code>finally</code> a través de los módulos verificadores), y un barrido separado, <code>cleanup_stale_lab_containers()</code>, elimina lo que haya quedado de una ejecución que crasheó, pasado un umbral de antigüedad — un crash a mitad de investigación no acumula contenedores indefinidamente.</p>

  <div class="doc-callout info">
    <strong>La única comprobación real en tiempo de ejecución sobre un objetivo remoto arbitrario.</strong> Casi nada en binoracle acepta una URL remota arbitraria para atacar — los pipelines de CVE siempre construyen su propio laboratorio descartable a partir de una fuente de paquete (un slug de WordPress.org/Drupal.org, una URL de git, un .zip). El único comando que sí toma una URL remota, <code>binoracle phpestate --url ...</code> (una huella pasiva de versión de PHP: una única petición GET, que lee solo cabeceras/cookies estándar que un servidor ya envía a cualquier visitante, nunca una ruta o payload fabricado), se niega a enviar incluso esa única petición a menos que el operador también pase <code>--authorized</code>; sin él, la función devuelve de inmediato sin construir ni enviar nada (<code>phpestate.py:fingerprint_php_remote</code>). Este es el único lugar del código donde "solo uso autorizado" es una comprobación en tiempo de ejecución y no solo texto de un aviso.
  </div>

  <h2 id="no-false-positives">Sin Falsos Positivos por Construcción</h2>
  <p>Una investigación de CVE termina en uno de tres estados distintos, que <code>report_generator.py</code> tiene cuidado de mantener separados en vez de colapsarlos en un simple sí/no:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Estado</th><th>Significado</th></tr></thead>
    <tbody>
      <tr><td><strong>VERIFICADO</strong></td><td>el PoC se reprodujo de verdad dentro de un sandbox Docker aislado; el <code>verified_evidence</code> del informe (p. ej. capturas de pantalla, diffs de respuesta) respalda la afirmación</td></tr>
      <tr><td><strong>INTENTADO, NO CONFIRMADO</strong></td><td>un laboratorio dinámico corrió, pero no produjo evidencia definitiva en ningún sentido</td></tr>
      <tr><td><strong>NO VERIFICADO DINÁMICAMENTE</strong></td><td>ningún laboratorio llegó a correr — solo análisis estático / hipótesis del LLM (por ejemplo, porque Docker no estaba disponible)</td></tr>
    </tbody>
  </table></div>
  <p><code>verified = True</code> solo se establece a partir del resultado de una ejecución real de laboratorio contra el contenedor aislado descrito arriba — nunca a partir de la propia confianza declarada por el LLM, ni de un simple pattern-matching sobre la descripción de un PoC. Esta es una disciplina de ingeniería que el proyecto aplica activamente, no una garantía matemática: varios bugs de falso positivo concretos (una cadena de confirmación que coincidía sin importar si el exploit funcionaba de verdad, una heurística de bypass de cabecera que se disparaba de más con peticiones de navegador normales) se encontraron y arreglaron en la propia historia de este proyecto — ver <a href="troubleshooting-es.html#engine">Solución de Problemas → Motor / Verificación</a> para los bugs y arreglos concretos. Trata cualquier resultado "verificado" con un campo de evidencia de baja confianza o inconsistente con la misma sospecha con la que lo tratan los propios mantenedores del proyecto.</p>

  <h2 id="data-local">Manejo de datos y local por defecto</h2>
  <p>La configuración por defecto corre enteramente en tu propia máquina: el backend de LLM es una instancia local de <a href="https://ollama.com" target="_blank" rel="noopener">Ollama</a> sirviendo <code>qwen2.5-coder</code> sobre su propio formato de cable compatible con OpenAI en <code>127.0.0.1:11434</code> — ninguna petición sale de la máquina. El backend también es configurable (<code>BINORACLE_BACKEND</code> / <code>BINORACLE_BASE_URL</code>): si lo apuntas explícitamente a un endpoint en la nube —una API compatible con OpenAI, o <code>BINORACLE_BACKEND=anthropic</code> con el extra opcional <code>anthropic</code> instalado— y aportas tu propia API key, bin0racle la usará. Eso es una configuración que el operador elige voluntariamente; nunca es el valor por defecto, y nada de lo que trae bin0racle de fábrica llama a una API de pago por sí mismo.</p>
  <p>Todo lo que se escribe a disco se queda en local, y nada de ello se sube a ningún sitio por parte de bin0racle:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Ruta</th><th>Contenido</th></tr></thead>
    <tbody>
      <tr><td><code>~/.cache/binoracle/</code></td><td>Consultas públicas cacheadas (respuestas de NVD, EPSS, OSV, CISA KEV) y estado de aprendizaje del motor — <code>cve_lessons.json</code>, <code>confidence_calibration.json</code>, <code>cve_similarity.json</code>, <code>retry_queue.json</code>, <code>cve_seen.json</code>, <code>docker_tags.json</code></td></tr>
      <tr><td><code>~/.binoracle/</code></td><td><code>reports/*.md</code> (informes generados), <code>history/</code> y <code>uploads/</code> (interfaz web), <code>cve_state.db</code> (base de datos SQLite de seguimiento de investigaciones), <code>repair_memory.db</code></td></tr>
      <tr><td><code>~/.config/binoracle/</code></td><td><code>ywh_scope.json</code> — un filtro de alcance de programa de bug bounty opcional y puramente local; solo decide qué CVEs se molesta en investigar el motor, y nunca se envía a ningún sitio</td></tr>
    </tbody>
  </table></div>
  <p>La única excepción opt-in a "nada sale de la máquina": establecer <code>BINORACLE_TELEGRAM_TOKEN</code> y <code>BINORACLE_TELEGRAM_CHAT_ID</code> hace que una ejecución por lotes envíe un breve resumen de ciclo a un bot de Telegram que tú controlas. Sin establecer —el valor por defecto— no se envía nada.</p>

  <h2 id="cve-intel">Fuentes Públicas de Inteligencia de CVEs</h2>
  <p>La investigación de CVEs consulta varias fuentes públicas y gratuitas de inteligencia de vulnerabilidades — cada una de ellas una petición GET de solo lectura, sin API key, sin cuenta y sin pago de por medio:</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Fuente</th><th>Para qué se usa</th></tr></thead>
    <tbody>
      <tr><td>NVD (<code>services.nvd.nist.gov</code>)</td><td>Registro primario del CVE: descripción, CVSS, versiones afectadas</td></tr>
      <tr><td>OSV.dev (Google)</td><td>Datos de vulnerabilidad estructurados, rangos de versiones afectadas</td></tr>
      <tr><td>GitHub Advisories / API GraphQL</td><td>Registros GHSA, commits de parche enlazados</td></tr>
      <tr><td>EPSS (<code>api.first.org</code>)</td><td>Puntuación de predicción de explotación</td></tr>
      <tr><td>CISA KEV</td><td>Marca de explotado activamente en el mundo real</td></tr>
      <tr><td>WPScan Vulnerability DB, Patchstack, Wordfence Threat Intel</td><td>Detalle de CVE específico de WordPress: función afectada, parámetro vulnerable</td></tr>
      <tr><td>vulners.com, Exploit-DB</td><td>Referencias agregadas y enlaces a PoCs públicos</td></tr>
      <tr><td>WordPress.org, npm, PyPI, RubyGems, Maven, Drupal.org</td><td>Registros de paquetes — metadatos de versión, no datos de vulnerabilidad</td></tr>
    </tbody>
  </table></div>
  <p>Esta es toda la superficie de red saliente del pipeline de investigación de CVEs. Todo lo que ocurre después —reproducir un PoC, ejecutar un exploit— sucede dentro del laboratorio aislado descrito arriba, nunca contra la internet pública.</p>

  <h2 id="authorized-use">Solo uso autorizado</h2>
  <p>La frase <strong>"SOLO USO AUTORIZADO"</strong> aparece a través de los módulos ofensivos —<code>cve_chain.py</code>, <code>kernel_exploit.py</code>, <code>firmware.py</code>, <code>libfuzzer_corpus.py</code>, <code>finetune.py</code>, <code>poc_pipeline.py</code>— y en las propias descripciones de herramientas del servidor MCP (<code>mcp_server.py</code>), tanto como docstring de módulo como incrustada directamente en los informes y esqueletos de exploit generados.</p>
  <div class="doc-callout warning">
    <strong>Qué cubre esto realmente.</strong> La superficie de objetivo real de bin0racle, por cómo está construida la herramienta: contenedores Docker efímeros que tú mismo provisionas localmente (todo verificador de CVE web/CMS), binarios/kernels/firmware que ya posees y ejecutas en tu propia VM o contenedor, y entornos de CTF/laboratorio. No está construida para —y en el pipeline de CVE no— escanear ni atacar a un tercero real arbitrario a través de internet sin que tú primero le proporciones un objetivo: una fuente de paquete, un binario, una imagen Docker. El texto del aviso en sí es informativo, escrito en cada informe y esqueleto de exploit generado como recordatorio del alcance previsto; el único lugar que lo respalda con una comprobación real en tiempo de ejecución es la puerta <code>phpestate --url</code> descrita arriba. Trata cualquier otro aviso de "uso autorizado" de este proyecto por lo que es: una declaración de alcance previsto, no un bloqueo técnico — mantenerte dentro de él depende de ti.
  </div>

</main>
</div>"""
    return shell("Modelo de seguridad: documentación bin0racle", "security", body, lang_other=("EN", "security.html"))


# ---------------------------------------------------------------------------
# FAQ page
# ---------------------------------------------------------------------------
def faq_page():
    _mcp_tool_count = _count_mcp_tools()
    body = f"""
<div class="doc-layout">
{wiki_sidebar("faq", "en")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">FAQ</h1>
  <p class="page-lead">Short, direct answers. For step-by-step diagnosis of specific bugs found and fixed in this project's own history, see <a href="troubleshooting.html">Troubleshooting</a> instead.</p>

  <h2 id="cost">Cost &amp; backend</h2>

  <h3>Do I need a paid account or API key?</h3>
  <p>No. The default setup runs entirely against a local <a href="https://ollama.com" target="_blank" rel="noopener">Ollama</a> instance serving <code>qwen2.5-coder</code>; no request leaves the machine and there's no signup. You can optionally point bin0racle at a paid cloud LLM (<code>BINORACLE_BACKEND</code> / <code>BINORACLE_BASE_URL</code>, or the <code>anthropic</code> backend) with your own key, but that's opt-in configuration, not a requirement.</p>

  <h3>Are any of the CVE intelligence lookups paid?</h3>
  <p>No. NVD, OSV.dev, GitHub Advisories, EPSS, CISA KEV, WPScan's vulnerability DB, Patchstack, Wordfence, vulners.com, and Exploit-DB are all queried as free, unauthenticated public endpoints — see <a href="security.html#cve-intel">Security → Public CVE Intelligence Sources</a>. No API key is sent to any of them.</p>

  <h2 id="docker-faq">Docker</h2>

  <h3>What happens if I don't have Docker installed?</h3>
  <p>Dynamic verification can't run: CVE investigations stay at "NOT DYNAMICALLY VERIFIED" (static analysis / LLM hypothesis only), and binary-exploit verification falls back to weaker OS-level isolation (<code>unshare</code> + <code>setarch</code> + resource limits) on Linux, or has no sandbox at all on a non-Linux host without Docker. The rest of the engine — CVE research, hypothesis generation, report writing — keeps working; it just can't produce a VERIFIED result. <code>binoracle doctor</code> tells you exactly what's missing and why.</p>

  <h2 id="legal-faq">Legal &amp; scope</h2>

  <h3>Does bin0racle attack real systems without my permission?</h3>
  <p>No. The CVE pipeline builds its own disposable Docker lab from a package source you point it at (a WordPress.org/Drupal.org slug, a git URL, a .zip) and attacks that container — never the live system a CVE was originally reported against. The one feature that reaches out to an arbitrary URL at all, a passive PHP-version fingerprint in <code>binoracle phpestate --url</code>, refuses to send even that single read-only request unless you also pass <code>--authorized</code>. See <a href="security.html">Security Model</a> for the full picture.</p>

  <h3>What does "NOT CONFIRMED" mean in a report?</h3>
  <p>It means a dynamic lab ran but didn't produce definitive evidence either way — not that the vulnerability doesn't exist. A separate, weaker status, "NOT DYNAMICALLY VERIFIED," means no lab even ran (for example, because Docker wasn't available). Only "VERIFIED" means the PoC was actually reproduced with evidence attached.</p>

  <h2 id="platform-faq">Platform &amp; integration</h2>

  <h3>What operating systems does it run on?</h3>
  <p>CI only runs on Ubuntu (Linux). macOS is used in practice — the codebase has macOS-specific handling (opening reports with <code>open</code> instead of <code>xdg-open</code>, and a documented <code>BINORACLE_FORCE_AMD64</code> workaround for Apple Silicon against x86-only Docker images). Windows support is <strong>unconfirmed</strong>: no Windows-specific code path or CI job was found, and the native (non-Docker) binary-exploit sandbox fallback explicitly requires Linux.</p>

  <h3>Can I use it from Claude Desktop or VS Code?</h3>
  <p>Yes, via MCP: bin0racle exposes its tools ({_mcp_tool_count or "~100"} registered with <code>@_tool(...)</code> in <code>mcp_server.py</code>, counted at build time) through its MCP server, connectable from Claude Desktop, VS Code (Continue), Zed, or any other MCP-compatible client. See <a href="mcp-tools.html">MCP Tools</a> for setup.</p>

  <h3>What's the difference between <code>binoracle investigate</code> and <code>binoracle cve-chain</code>?</h3>
  <p><code>investigate</code> runs the full pipeline for a single CVE: NVD lookup, LLM hypothesis, lab build, PoC verification, report. <code>cve-chain</code> orchestrates several CVEs as stages of one attack path (for example, a web RCE CVE that gets you a shell, feeding into a local-privilege-escalation CVE that gets you root), carrying each stage's assumed outcome forward as the next stage's precondition, and produces one combined chain report. See <a href="cve-chains.html">CVE Chains</a> for details.</p>

</main>
</div>"""
    return shell("FAQ: bin0racle docs", "faq", body, lang_other=("ES", "faq-es.html"))


def faq_es_page():
    _mcp_tool_count = _count_mcp_tools()
    body = f"""
<div class="doc-layout">
{wiki_sidebar("faq", "es")}
<main class="doc-content" style="max-width:860px">
  <h1 id="overview">Preguntas frecuentes</h1>
  <p class="page-lead">Respuestas cortas y directas. Para el diagnóstico paso a paso de bugs concretos encontrados y arreglados en la propia historia de este proyecto, ve a <a href="troubleshooting-es.html">Solución de Problemas</a> en su lugar.</p>

  <h2 id="cost">Coste y backend</h2>

  <h3>¿Necesito una cuenta o API key de pago?</h3>
  <p>No. La configuración por defecto corre enteramente contra una instancia local de <a href="https://ollama.com" target="_blank" rel="noopener">Ollama</a> sirviendo <code>qwen2.5-coder</code>; ninguna petición sale de la máquina y no hay registro de ningún tipo. Opcionalmente puedes apuntar bin0racle a un LLM de pago en la nube (<code>BINORACLE_BACKEND</code> / <code>BINORACLE_BASE_URL</code>, o el backend <code>anthropic</code>) con tu propia clave, pero eso es una configuración opt-in, no un requisito.</p>

  <h3>¿Alguna de las consultas de inteligencia de CVEs es de pago?</h3>
  <p>No. NVD, OSV.dev, GitHub Advisories, EPSS, CISA KEV, la base de vulnerabilidades de WPScan, Patchstack, Wordfence, vulners.com y Exploit-DB se consultan todas como endpoints públicos gratuitos y sin autenticación — ver <a href="security-es.html#cve-intel">Modelo de seguridad → Fuentes Públicas de Inteligencia de CVEs</a>. No se envía ninguna API key a ninguna de ellas.</p>

  <h2 id="docker-faq">Docker</h2>

  <h3>¿Qué pasa si no tengo Docker instalado?</h3>
  <p>La verificación dinámica no puede correr: las investigaciones de CVE se quedan en "NO VERIFICADO DINÁMICAMENTE" (solo análisis estático / hipótesis del LLM), y la verificación de exploits de binarios recurre a un aislamiento más débil a nivel de sistema operativo (<code>unshare</code> + <code>setarch</code> + límites de recursos) en Linux, o no tiene sandbox alguno en un host que no sea Linux y sin Docker. El resto del motor —investigación de CVEs, generación de hipótesis, redacción de informes— sigue funcionando; simplemente no puede producir un resultado VERIFICADO. <code>binoracle doctor</code> te dice exactamente qué falta y por qué.</p>

  <h2 id="legal-faq">Legal y alcance</h2>

  <h3>¿bin0racle ataca sistemas reales sin mi permiso?</h3>
  <p>No. El pipeline de CVE construye su propio laboratorio Docker descartable a partir de una fuente de paquete que tú le indicas (un slug de WordPress.org/Drupal.org, una URL de git, un .zip) y ataca ese contenedor — nunca el sistema real contra el que se reportó originalmente un CVE. La única función que llega a alcanzar una URL arbitraria, una huella pasiva de versión de PHP en <code>binoracle phpestate --url</code>, se niega a enviar incluso esa única petición de solo lectura a menos que también pases <code>--authorized</code>. Ver <a href="security-es.html">Modelo de seguridad</a> para el panorama completo.</p>

  <h3>¿Qué significa "NOT CONFIRMED" en un informe?</h3>
  <p>Significa que un laboratorio dinámico corrió pero no produjo evidencia definitiva en ningún sentido — no que la vulnerabilidad no exista. Un estado distinto y más débil, "NO VERIFICADO DINÁMICAMENTE", significa que ni siquiera llegó a correr un laboratorio (por ejemplo, porque Docker no estaba disponible). Solo "VERIFICADO" significa que el PoC se reprodujo de verdad con evidencia adjunta.</p>

  <h2 id="platform-faq">Plataforma e integración</h2>

  <h3>¿En qué sistemas operativos funciona?</h3>
  <p>El CI solo corre en Ubuntu (Linux). macOS se usa en la práctica — el código tiene manejo específico de macOS (abrir informes con <code>open</code> en vez de <code>xdg-open</code>, y un workaround documentado <code>BINORACLE_FORCE_AMD64</code> para Apple Silicon contra imágenes Docker solo-x86). El soporte de Windows está <strong>sin confirmar</strong>: no se encontró ninguna ruta de código específica de Windows ni ningún job de CI, y el fallback nativo (sin Docker) del sandbox de exploits de binarios exige Linux explícitamente.</p>

  <h3>¿Puedo usarlo desde Claude Desktop o VS Code?</h3>
  <p>Sí, vía MCP: bin0racle expone sus herramientas ({_mcp_tool_count or "~100"} registradas con <code>@_tool(...)</code> en <code>mcp_server.py</code>, contadas en el momento de construir el sitio) a través de su servidor MCP, conectable desde Claude Desktop, VS Code (Continue), Zed, o cualquier otro cliente compatible con MCP. Ver <a href="mcp-tools-es.html">Herramientas MCP</a> para la configuración.</p>

  <h3>¿Cuál es la diferencia entre <code>binoracle investigate</code> y <code>binoracle cve-chain</code>?</h3>
  <p><code>investigate</code> ejecuta el pipeline completo para un único CVE: consulta NVD, hipótesis del LLM, construcción del laboratorio, verificación del PoC, informe. <code>cve-chain</code> orquesta varios CVEs como etapas de una sola ruta de ataque (por ejemplo, un CVE de RCE web que te da una shell, alimentando a un CVE de escalada de privilegios local que te da root), llevando el resultado asumido de cada etapa como precondición de la siguiente, y produce un único informe de cadena combinado. Ver <a href="cve-chains-es.html">Cadenas de CVEs</a> para más detalles.</p>

</main>
</div>"""
    return shell("Preguntas Frecuentes: documentación bin0racle", "faq", body, lang_other=("EN", "faq.html"))


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
def build():
    # Clean and recreate site/
    if os.path.exists(SITE):
        shutil.rmtree(SITE)
    os.makedirs(SITE)

    # Copy assets
    assets_src = os.path.join(DOCS, "assets")
    assets_dst = os.path.join(SITE, "assets")
    if os.path.exists(assets_src):
        shutil.copytree(assets_src, assets_dst)

    # Landing page
    with open(os.path.join(SITE, "index.html"), "w", encoding="utf-8") as f:
        f.write(index_page())
    print("  index.html")

    # Tutorial pages
    with open(os.path.join(SITE, "tutorial.html"), "w", encoding="utf-8") as f:
        f.write(tutorial_page())
    print("  tutorial.html")
    with open(os.path.join(SITE, "tutorial-es.html"), "w", encoding="utf-8") as f:
        f.write(tutorial_es_page())
    print("  tutorial-es.html")

    # Roadmap page
    with open(os.path.join(SITE, "roadmap.html"), "w", encoding="utf-8") as f:
        f.write(roadmap_page())
    print("  roadmap.html")

    with open(os.path.join(SITE, "roadmap-es.html"), "w", encoding="utf-8") as f:
        f.write(roadmap_es_page())
    print("  roadmap-es.html")

    # Spanish wiki home
    with open(os.path.join(SITE, "index-es.html"), "w", encoding="utf-8") as f:
        f.write(docs_es_page())
    print("  index-es.html")

    # New wiki pages
    with open(os.path.join(SITE, "architecture.html"), "w", encoding="utf-8") as f:
        f.write(architecture_page())
    print("  architecture.html")

    with open(os.path.join(SITE, "architecture-es.html"), "w", encoding="utf-8") as f:
        f.write(architecture_es_page())
    print("  architecture-es.html")

    with open(os.path.join(SITE, "getting-started.html"), "w", encoding="utf-8") as f:
        f.write(getting_started_page())
    print("  getting-started.html")

    with open(os.path.join(SITE, "reference.html"), "w", encoding="utf-8") as f:
        f.write(reference_page())
    print("  reference.html")

    with open(os.path.join(SITE, "deployment.html"), "w", encoding="utf-8") as f:
        f.write(deployment_page())
    print("  deployment.html")

    with open(os.path.join(SITE, "contributing.html"), "w", encoding="utf-8") as f:
        f.write(contributing_page())
    print("  contributing.html")

    with open(os.path.join(SITE, "troubleshooting.html"), "w", encoding="utf-8") as f:
        f.write(troubleshooting_page())
    print("  troubleshooting.html")

    with open(os.path.join(SITE, "changelog.html"), "w", encoding="utf-8") as f:
        f.write(changelog_page())
    print("  changelog.html")

    with open(os.path.join(SITE, "getting-started-es.html"), "w", encoding="utf-8") as f:
        f.write(getting_started_es_page())
    print("  getting-started-es.html")

    with open(os.path.join(SITE, "reference-es.html"), "w", encoding="utf-8") as f:
        f.write(reference_es_page())
    print("  reference-es.html")

    with open(os.path.join(SITE, "deployment-es.html"), "w", encoding="utf-8") as f:
        f.write(deployment_es_page())
    print("  deployment-es.html")

    with open(os.path.join(SITE, "contributing-es.html"), "w", encoding="utf-8") as f:
        f.write(contributing_es_page())
    print("  contributing-es.html")

    with open(os.path.join(SITE, "troubleshooting-es.html"), "w", encoding="utf-8") as f:
        f.write(troubleshooting_es_page())
    print("  troubleshooting-es.html")

    with open(os.path.join(SITE, "changelog-es.html"), "w", encoding="utf-8") as f:
        f.write(changelog_es_page())
    print("  changelog-es.html")

    with open(os.path.join(SITE, "cve-chains.html"), "w", encoding="utf-8") as f:
        f.write(cve_chains_page())
    print("  cve-chains.html")

    with open(os.path.join(SITE, "cve-chains-es.html"), "w", encoding="utf-8") as f:
        f.write(cve_chains_es_page())
    print("  cve-chains-es.html")

    with open(os.path.join(SITE, "cve-results.html"), "w", encoding="utf-8") as f:
        f.write(cve_results_page())
    print("  cve-results.html")

    with open(os.path.join(SITE, "cve-results-es.html"), "w", encoding="utf-8") as f:
        f.write(cve_results_es_page())
    print("  cve-results-es.html")

    with open(os.path.join(SITE, "firmware.html"), "w", encoding="utf-8") as f:
        f.write(firmware_page())
    print("  firmware.html")

    with open(os.path.join(SITE, "firmware-es.html"), "w", encoding="utf-8") as f:
        f.write(firmware_es_page())
    print("  firmware-es.html")

    with open(os.path.join(SITE, "kernel-exploits.html"), "w", encoding="utf-8") as f:
        f.write(kernel_exploits_page())
    print("  kernel-exploits.html")

    with open(os.path.join(SITE, "kernel-exploits-es.html"), "w", encoding="utf-8") as f:
        f.write(kernel_exploits_es_page())
    print("  kernel-exploits-es.html")

    with open(os.path.join(SITE, "finetune.html"), "w", encoding="utf-8") as f:
        f.write(finetune_page())
    print("  finetune.html")

    with open(os.path.join(SITE, "finetune-es.html"), "w", encoding="utf-8") as f:
        f.write(finetune_es_page())
    print("  finetune-es.html")

    with open(os.path.join(SITE, "mcp-tools.html"), "w", encoding="utf-8") as f:
        f.write(mcp_tools_page())
    print("  mcp-tools.html")

    with open(os.path.join(SITE, "mcp-tools-es.html"), "w", encoding="utf-8") as f:
        f.write(mcp_tools_es_page())
    print("  mcp-tools-es.html")

    with open(os.path.join(SITE, "web-ui.html"), "w", encoding="utf-8") as f:
        f.write(web_ui_page())
    print("  web-ui.html")

    with open(os.path.join(SITE, "web-ui-es.html"), "w", encoding="utf-8") as f:
        f.write(web_ui_es_page())
    print("  web-ui-es.html")

    with open(os.path.join(SITE, "security.html"), "w", encoding="utf-8") as f:
        f.write(security_page())
    print("  security.html")

    with open(os.path.join(SITE, "security-es.html"), "w", encoding="utf-8") as f:
        f.write(security_es_page())
    print("  security-es.html")

    with open(os.path.join(SITE, "faq.html"), "w", encoding="utf-8") as f:
        f.write(faq_page())
    print("  faq.html")

    with open(os.path.join(SITE, "faq-es.html"), "w", encoding="utf-8") as f:
        f.write(faq_es_page())
    print("  faq-es.html")

    print(f"\nSite written to {SITE}/")

if __name__ == "__main__":
    build()
