# Project instructions

## Commits and publishing (standing rule from the owner)

- **Always commit and push.** Every change goes to origin
  (`github.com/sirbits/wrice-zlt-s20-unlocker`) in the same session; never leave
  work only in the local checkout. Push to the current working branch.
- **Author is sirbits only.** Never add an AI, agent, tool or any assistant as
  author, co-author, contributor or collaborator. No `Co-Authored-By` line, no
  "Generated with ..." footer, no attribution of any kind in commits, PRs,
  issues, code comments, docs or files.
- Keep the existing message style: lowercase area prefix, terse body, why over
  what.

## Engineering rules (from SPEC.md)

- **No hardcoded transport, link, model or IP.** Wi-Fi, LAN and USB-RNDIS are
  equal citizens; probe each local link and bind every probe to its own
  interface. A `link`/`--link` filter is opt-in only, never a default.
- **Per-device data must not cross-talk.** Pages, saved view state, buffers,
  caches and readings are keyed by the device they came from.
- **Family-wide, discovered data over assumptions.** Discover key names, nv
  tools, ports, goform ids and daemons from the unit; fall back, never assume.
- No em dashes in committed text.
