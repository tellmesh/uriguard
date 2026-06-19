# uriguard

URI guard: operation limits, shell allowlist/denylist, risk gate, dry-run policy.

Part of the TellMesh URI ecosystem (extracted from uriresolver). See `uricontrol`.

## Ekosystem TellMesh

Orchestrator: **[urisys](https://github.com/tellmesh/urisys)** · Mapa: **[MESH.md](https://github.com/tellmesh/urisys/blob/main/docs/MESH.md)** · Model: **[ECOSYSTEM.md](https://github.com/tellmesh/urisys/blob/main/docs/ECOSYSTEM.md)**

| Pole | Wartość |
|------|---------|
| **Warstwa** | Policy gate |
| **Moduł** | `uri_guard` |
| **Orchestrator** | [urisys](https://github.com/tellmesh/urisys) |
| **Rola** | Shell allowlist, limits, risk gate (uricontrol dependency) |

Runtime edge: **`uri_control.edge`** w pakiecie **`uricontrol`** (legacy PyPI `uricore` / `urisysedge` usunięty 2026-06).
Resolver intencji: **`uriresolver`** (`uri_resolver`) + transport w **`uritransport`**; policy gate: **`uriguard`** (`uri_guard`).

<!-- end-ecosystem -->
