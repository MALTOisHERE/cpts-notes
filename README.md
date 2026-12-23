# CPTS Field Notes

<p align="center">
  <img src="images/cpts-badge.png" alt="HTB CPTS badge" width="160" />
</p>

Condensed, hands-on notes for every module in the Hack The Box Academy "Penetration Tester" (CPTS) certification path. Each module file was built by reading the module's full section text directly, not just the official cheatsheet, and distilling it into exam-ready notes with exact commands and syntax preserved.

## What's in this repo

- **`modules/`** - the 28 note files, one per HTB Academy CPTS module. Every file follows the same structure: Overview, Key Concepts, Tools & Commands, Enumeration, Exploitation / Technique Walkthrough, Privilege Escalation Notes, Cheat Sheet / Quick Reference, Related HTB Machines / Labs, and Gotchas & Lessons Learned.
- **`docs.json`** - config for the hosted [Mintlify](https://mintlify.com) site: navigation, theme, colors, logo, and the MCP/AI-agent-facing settings described below.
- **`index.md`** - the hosted site's landing page (the Mintlify-facing twin of this README).
- **`logo/`, `images/`** - branding assets used by the hosted site and this README.
- **`LICENSE`** - MIT.

The notes are plain Markdown, no build step, no generated output committed anywhere: what you see in `modules/` is exactly what both GitHub and the hosted site render.

## How to use this

Read it as a website, or browse `modules/` directly on GitHub, or clone the repo and open the files in any Markdown viewer. Every module follows the same structure: Overview, Key Concepts, Tools & Commands, Enumeration, Exploitation / Technique Walkthrough, Privilege Escalation Notes, Cheat Sheet / Quick Reference, Related HTB Machines / Labs, and Gotchas & Lessons Learned.

The website is hosted on [Mintlify](https://mintlify.com), built from `docs.json` and the Markdown files in this repo: edit a file under `modules/` (or `README.md`), commit, push, and Mintlify rebuilds and redeploys automatically. There is no local build step and nothing to regenerate or commit by hand.

One-time setup for this to work: connect this repository to a Mintlify project (Mintlify dashboard -> Git Settings -> install the GitHub App, select this repo and the `main` branch), then set the custom domain in Mintlify's Site -> Publishing settings and point its DNS records at Mintlify as shown there.

## Using this with AI agents / MCP

Every page on the hosted site is also available as raw Markdown by appending `.md` to its URL (for example `https://cpts.malto.icu/modules/04-footprinting.md`), and `https://cpts.malto.icu/llms.txt` lists every page with its description and raw-Markdown link. The site also exposes a native MCP server at `https://cpts.malto.icu/mcp` (remote, streamable-HTTP, no auth required), so an agent can query it directly instead of crawling pages.

**Claude Code**:
```bash
claude mcp add --transport http cpts-notes https://cpts.malto.icu/mcp
```

**Codex**:
```bash
codex mcp add cpts-notes --url https://cpts.malto.icu/mcp
```

**Cursor**: add to `~/.cursor/mcp.json` (every project) or `.cursor/mcp.json` in a project root (shareable with a team):
```json
{
  "mcpServers": {
    "cpts-notes": {
      "url": "https://cpts.malto.icu/mcp"
    }
  }
}
```

**ChatGPT**: available on Business, Enterprise, and Edu plans only (not Plus/Pro/free) under Settings -> Connectors -> Add custom MCP server, using the URL above.

**Other MCP-compatible tools**: any client that supports a remote, unauthenticated, streamable-HTTP MCP server can connect to the same URL directly.

## A note on antivirus / Windows Defender

These notes contain real exploit commands, payloads, and tool syntax (Mimikatz, msfvenom, reverse shells, credential-dumping one-liners, etc.) as plain text for reference. Some antivirus products flag files containing this kind of text as suspicious even though nothing here is executable. If your AV quarantines or complains about files in this repo after cloning, add an exclusion for the folder you cloned it into.

## Modules

### Fundamentals
- [01. Penetration Testing Process](modules/01-penetration-testing-process.md)
- [02. Getting Started](modules/02-getting-started.md)
- [03. Network Enumeration with Nmap](modules/03-network-enumeration-with-nmap.md)

### Information Gathering
- [04. Footprinting](modules/04-footprinting.md)
- [05. Information Gathering - Web Edition](modules/05-information-gathering-web-edition.md)
- [06. Vulnerability Assessment](modules/06-vulnerability-assessment.md)

### Tooling & Infrastructure
- [07. File Transfers](modules/07-file-transfers.md)
- [08. Shells & Payloads](modules/08-shells-and-payloads.md)
- [09. Using the Metasploit Framework](modules/09-using-the-metasploit-framework.md)
- [10. Password Attacks](modules/10-password-attacks.md)
- [11. Attacking Common Services](modules/11-attacking-common-services.md)
- [12. Pivoting, Tunneling, and Port Forwarding](modules/12-pivoting-tunneling-port-forwarding.md)

### Active Directory
- [13. Active Directory Enumeration & Attacks](modules/13-active-directory-enumeration-attacks.md)

### Web Application Attacks
- [14. Using Web Proxies](modules/14-using-web-proxies.md)
- [15. Attacking Web Applications with Ffuf](modules/15-attacking-web-applications-with-ffuf.md)
- [16. Login Brute Forcing](modules/16-login-brute-forcing.md)
- [17. SQL Injection Fundamentals](modules/17-sql-injection-fundamentals.md)
- [18. SQLMap Essentials](modules/18-sqlmap-essentials.md)
- [19. Cross-Site Scripting (XSS)](modules/19-cross-site-scripting-xss.md)
- [20. File Inclusion](modules/20-file-inclusion.md)
- [21. File Upload Attacks](modules/21-file-upload-attacks.md)
- [22. Command Injections](modules/22-command-injections.md)
- [23. Web Attacks](modules/23-web-attacks.md)
- [24. Attacking Common Applications](modules/24-attacking-common-applications.md)

### Privilege Escalation
- [25. Linux Privilege Escalation](modules/25-linux-privilege-escalation.md)
- [26. Windows Privilege Escalation](modules/26-windows-privilege-escalation.md)

### Reporting & Capstone
- [27. Documentation & Reporting](modules/27-documentation-reporting.md)
- [28. Attacking Enterprise Networks](modules/28-attacking-enterprise-networks.md)

## Source

Notes are based on the official HTB Academy module text for the CPTS path, read in full per module and rewritten in condensed form, with commands and syntax kept exact for use as exam reference.

## License

[MIT](LICENSE)

