// Static site generator for CPTS Field Notes.
// Reads README.md + modules/*.md from the notes repo and pre-renders a
// real multi-page static site into <repo>/docs, ready for GitHub Pages
// (Settings -> Pages -> Deploy from branch -> main / docs, no Actions needed).

const fs = require("fs");
const path = require("path");
const { marked } = require("marked");

const REPO = path.join(__dirname, "..", "..");
const OUT = path.join(REPO, "docs");
const REPO_URL = "https://github.com/MALTOisHERE/cpts-notes";

marked.setOptions({ gfm: true, breaks: false });

const GROUPS = [
  { name: "Fundamentals", items: ["01", "02", "03"] },
  { name: "Information Gathering", items: ["04", "05", "06"] },
  { name: "Tooling & Infrastructure", items: ["07", "08", "09", "10", "11", "12"] },
  { name: "Active Directory", items: ["13"] },
  { name: "Web Application Attacks", items: ["14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24"] },
  { name: "Privilege Escalation", items: ["25", "26"] },
  { name: "Reporting & Capstone", items: ["27", "28"] },
];

// Small line icons (no external icon set / CDN), one per sidebar group.
const GROUP_ICON_PATHS = {
  "Fundamentals": '<circle cx="8" cy="8" r="6"/><path d="M10.2 5.8 8.8 8.8 5.8 10.2 7.2 7.2z"/>',
  "Information Gathering": '<circle cx="6.8" cy="6.8" r="4.3"/><path d="M10 10l3.2 3.2"/>',
  "Tooling & Infrastructure": '<rect x="1.5" y="2.5" width="13" height="11" rx="1.6"/><path d="M4 6.3 6.4 8 4 9.7M8.2 10h3.3"/>',
  "Active Directory": '<rect x="2" y="2.2" width="12" height="3.8" rx="1"/><rect x="2" y="10" width="12" height="3.8" rx="1"/><circle cx="4.3" cy="4.1" r="0.6" fill="currentColor" stroke="none"/><circle cx="4.3" cy="11.9" r="0.6" fill="currentColor" stroke="none"/>',
  "Web Application Attacks": '<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2 2.2 2 9.8 0 12c-2-2.2-2-9.8 0-12z"/>',
  "Privilege Escalation": '<circle cx="5.2" cy="8" r="2.6"/><path d="M7.6 8h5.9M11.3 8v1.8M13.1 8v1.8"/>',
  "Reporting & Capstone": '<path d="M4 13.5V2.3h6.2L13 5.1v8.4a0.6 0.6 0 0 1-0.6.6H4.6a0.6 0.6 0 0 1-.6-.6z"/><path d="M10.2 2.3v2.8H13"/>',
};
function groupIcon(name) {
  const paths = GROUP_ICON_PATHS[name] || "";
  return `<svg class="group-icon" viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
}
const HOME_ICON = '<svg class="nav-home-icon" viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 7.3 8 2.6l6 4.7"/><path d="M3.4 6.3V13.1h9.2V6.3"/></svg>';
const GITHUB_ICON = '<svg viewBox="0 0 16 16" width="14" height="14" fill="currentColor" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>';

const TITLES = {
  "01": "Penetration Testing Process",
  "02": "Getting Started",
  "03": "Network Enumeration with Nmap",
  "04": "Footprinting",
  "05": "Information Gathering – Web Edition",
  "06": "Vulnerability Assessment",
  "07": "File Transfers",
  "08": "Shells & Payloads",
  "09": "Using the Metasploit Framework",
  "10": "Password Attacks",
  "11": "Attacking Common Services",
  "12": "Pivoting, Tunneling & Port Forwarding",
  "13": "Active Directory Enumeration & Attacks",
  "14": "Using Web Proxies",
  "15": "Attacking Web Applications with Ffuf",
  "16": "Login Brute Forcing",
  "17": "SQL Injection Fundamentals",
  "18": "SQLMap Essentials",
  "19": "Cross-Site Scripting (XSS)",
  "20": "File Inclusion",
  "21": "File Upload Attacks",
  "22": "Command Injections",
  "23": "Web Attacks",
  "24": "Attacking Common Applications",
  "25": "Linux Privilege Escalation",
  "26": "Windows Privilege Escalation",
  "27": "Documentation & Reporting",
  "28": "Attacking Enterprise Networks",
};

const FILES = {};
for (const id of Object.keys(TITLES)) {
  const slug = fs.readdirSync(path.join(REPO, "modules")).find((f) => f.startsWith(id + "-"));
  FILES[id] = slug;
}

const ORDER = Object.keys(TITLES).sort();

// ---- markdown helpers (same escaping rule as the artifact version) --------
function escapeAngles(text) {
  return text
    .split(/(```[\s\S]*?```)/g)
    .map((seg) => {
      if (seg.startsWith("```")) return seg;
      return seg
        .split(/(`[^`\n]*`)/g)
        .map((part) => {
          if (part.length > 1 && part.startsWith("`") && part.endsWith("`")) return part;
          return part.replace(/</g, "&lt;").replace(/>/g, "&gt;");
        })
        .join("");
    })
    .join("");
}

function mdToHtml(raw, { atRoot }) {
  let html = marked.parse(escapeAngles(raw));
  // rewrite source-markdown links into the generated site's real paths
  html = html.replace(/href="modules\/(\d\d)-[^"]*\.md"/g, (m, id) => {
    const htmlFile = FILES[id].replace(/\.md$/, ".html");
    return atRoot ? `href="modules/${htmlFile}"` : `href="${htmlFile}"`;
  });
  html = html.replace(/href="README\.md"/g, atRoot ? 'href="index.html"' : 'href="../index.html"');
  return html;
}

function addCopyMarkup(html) {
  // wrap every <pre> in a .code-block with a Copy button (hooked up by assets/app.js)
  return html.replace(/<pre>/g, '<div class="code-block"><pre>').replace(/<\/pre>/g, "</pre><button type=\"button\" class=\"copy-btn\">Copy</button></div>");
}

// ---- shared layout ---------------------------------------------------------
function navHtml(activeId, prefix) {
  const groups = GROUPS.map((g) => {
    const links = g.items
      .map((id) => {
        const file = FILES[id].replace(/\.md$/, ".html");
        const active = activeId === id ? " active" : "";
        return `<a class="nav-item${active}" href="${prefix}modules/${file}" title="${TITLES[id]}"><span class="nav-num">${id}</span><span class="nav-title">${TITLES[id]}</span></a>`;
      })
      .join("");
    return `<div class="group"><div class="group-label">${groupIcon(g.name)}<span>${g.name}</span></div>${links}</div>`;
  }).join("");
  return groups;
}

function neighborsOf(id) {
  if (id === "index") return { prev: null, next: { id: "01", title: TITLES["01"] } };
  const idx = ORDER.indexOf(id);
  const prev = idx <= 0 ? { id: "index", title: "Path overview" } : { id: ORDER[idx - 1], title: TITLES[ORDER[idx - 1]] };
  const next = idx === ORDER.length - 1 ? null : { id: ORDER[idx + 1], title: TITLES[ORDER[idx + 1]] };
  return { prev, next };
}

function footerNav(id, prefix) {
  const { prev, next } = neighborsOf(id);
  const link = (n, cls, dir) => {
    if (!n) return "<span></span>";
    const href = n.id === "index" ? `${prefix}index.html` : `${prefix}modules/${FILES[n.id].replace(/\.md$/, ".html")}`;
    return `<a class="${cls}" href="${href}"><span class="dir">${dir}</span>${n.title}</a>`;
  };
  return `<div class="reader-nav">${link(prev, "", "&larr; previous")}${link(next, "next", "next &rarr;")}</div>`;
}

function page({ id, title, bodyHtml, prefix, crumb }) {
  const desc =
    id === "index"
      ? "Path overview for the HTB CPTS field notes: a grouped list of all 28 modules."
      : `CPTS field notes for HTB Academy module ${id}, ${title}: condensed concepts, exact commands and a cheat sheet.`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>${title === "Path overview" ? "CPTS Field Notes" : title + " · CPTS Field Notes"}</title>
<meta name="description" content="${desc}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:ital,wght@0,400;0,500;0,600;0,700;1,400&family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="${prefix}assets/style.css">
</head>
<body>
<div class="layout">
  <nav class="sidebar" id="sidebar" aria-label="Module navigation">
    <div class="brand">
      <h1>CPTS<span>://</span>notes</h1>
      <div class="brand-actions">
        <a class="icon-btn${id === "index" ? " active" : ""}" href="${prefix}index.html" aria-label="Path overview" title="Path overview">${HOME_ICON}</a>
        <a class="icon-btn" href="${REPO_URL}" target="_blank" rel="noopener noreferrer" aria-label="View source on GitHub" title="View source on GitHub">${GITHUB_ICON}</a>
        <button class="icon-btn theme-toggle" id="themeToggle" type="button" aria-label="Toggle color theme" title="Toggle theme">&#9680;</button>
      </div>
    </div>
    <p class="subhead">Field notes for the HTB Certified Penetration Testing Specialist path, 28 modules, read in full and condensed.</p>
    <div class="filter-wrap">
      <input class="filter-input" id="filterInput" type="search" placeholder="Filter modules..." aria-label="Filter modules by title">
    </div>
    ${navHtml(id, prefix)}
    <p class="no-match" id="noMatch" style="display:none;">No module matches that filter.</p>
  </nav>
  <div class="scrim" id="scrim"></div>
  <main class="main">
    <div class="topbar">
      <button class="menu-btn" id="menuBtn" type="button" aria-label="Open module list">&#9776;</button>
      <strong>${title}</strong>
    </div>
    <div class="reader">
      ${crumb}
      ${bodyHtml}
      ${footerNav(id, prefix)}
    </div>
  </main>
</div>
<script src="${prefix}assets/app.js"></script>
</body>
</html>
`;
}

// ---- build ------------------------------------------------------------------
fs.mkdirSync(path.join(OUT, "modules"), { recursive: true });
fs.mkdirSync(path.join(OUT, "assets"), { recursive: true });
fs.writeFileSync(path.join(OUT, ".nojekyll"), "");
fs.writeFileSync(path.join(OUT, "CNAME"), "cpts.malto.icu\n");
fs.copyFileSync(path.join(__dirname, "style.css"), path.join(OUT, "assets", "style.css"));
fs.copyFileSync(path.join(__dirname, "app.js"), path.join(OUT, "assets", "app.js"));

// home page from README.md
const readme = fs.readFileSync(path.join(REPO, "README.md"), "utf8");
const homeHtml = addCopyMarkup(mdToHtml(readme, { atRoot: true }));
fs.writeFileSync(
  path.join(OUT, "index.html"),
  page({ id: "index", title: "Path overview", bodyHtml: homeHtml, prefix: "", crumb: "" })
);

// one page per module
for (const id of ORDER) {
  const raw = fs.readFileSync(path.join(REPO, "modules", FILES[id]), "utf8");
  const bodyHtml = addCopyMarkup(mdToHtml(raw, { atRoot: false }));
  const crumb = `<p class="crumb"><a href="../index.html">CPTS Field Notes</a> / Module ${id}</p>`;
  fs.writeFileSync(
    path.join(OUT, "modules", FILES[id].replace(/\.md$/, ".html")),
    page({ id, title: TITLES[id], bodyHtml, prefix: "../", crumb })
  );
}

console.log("Built", ORDER.length + 1, "pages into", OUT);
