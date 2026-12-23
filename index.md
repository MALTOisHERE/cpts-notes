---
title: "CPTS Field Notes"
description: "Condensed, hands-on field notes for all 28 modules of the HTB Certified Penetration Testing Specialist (CPTS) path."
---

<div style="display:flex;justify-content:center;align-items:center;gap:1.5rem;margin:0 0 1.5rem;">
  <img src="/images/cpts-badge.png" alt="HTB CPTS badge" width="160" />
  <img src="/images/mage.png" alt="CPTS mage artwork" width="160" />
</div>

Condensed, hands-on notes for every module in the Hack The Box Academy "Penetration Tester" (CPTS) certification path. Each module file was built by reading the module's full section text directly, not just the official cheatsheet, and distilling it into exam-ready notes with exact commands and syntax preserved.

## How to use this

Browse the modules in the sidebar. Every module follows the same structure: Overview, Key Concepts, Tools & Commands, Enumeration, Exploitation / Technique Walkthrough, Privilege Escalation Notes, Cheat Sheet / Quick Reference, Related HTB Machines / Labs, and Gotchas & Lessons Learned.

## Using this with AI agents / MCP

Every page here is also available as raw Markdown by appending `.md` to its URL (for example `https://cpts.malto.icu/modules/04-footprinting.md`), and `https://cpts.malto.icu/llms.txt` lists every page with its description and raw-Markdown link. This site also exposes a native MCP server at `https://cpts.malto.icu/mcp` (remote, streamable-HTTP, no auth required), so an agent can query it directly instead of crawling pages.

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

These notes contain real exploit commands, payloads, and tool syntax (Mimikatz, msfvenom, reverse shells, credential-dumping one-liners, etc.) as plain text for reference. Some antivirus products flag files containing this kind of text as suspicious even though nothing here is executable. If your AV quarantines or complains about files after cloning the [source repo](https://github.com/MALTOisHERE/cpts-notes), add an exclusion for the folder you cloned it into.

## Source

Notes are based on the official HTB Academy module text for the CPTS path, read in full per module and rewritten in condensed form, with commands and syntax kept exact for use as exam reference.

## License

[MIT](https://github.com/MALTOisHERE/cpts-notes/blob/main/LICENSE)
