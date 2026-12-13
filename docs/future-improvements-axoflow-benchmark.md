# Hanabi Future Improvements: Axoflow Benchmark (`AxoDetect`, `AxoRouter`, `AxoConsole`)

**Date:** 2026-12-13  
**Reference Targets:** `https://axoflow.com/axodetect`, `https://axoflow.com/axorouter`, `https://axoflow.com/axoflow-platform`  
**Scope:** Feature roadmap and web UI/UX improvements for Hanabi beyond Slice 1 MVP (`docs/superpowers/specs/2026-12-12-hanabi-mvp-design.md`).

---

## 1. Engine Alignment: `rsigma` in Both Platforms

Axoflow's **AxoDetect** explicitly uses Timescale's open-source Rust **`rsigma`** engine (`https://github.com/timescale/rsigma`) to compile Sigma rules into matchers and evaluate telemetry in-stream before logs reach a downstream SIEM.

Hanabi already embeds the same core Rust workspace dependencies (`rsigma-parser`, `rsigma-eval`, `rsigma-runtime` `0.30.0` in `Cargo.toml`) and implements several foundational capabilities matching AxoDetect's Early Access feature set:

- In-stream Rust `rsigma` evaluation in `hanabi-agent` with atomic `ArcSwap` rule hot-reloading (`crates/hanabi-agent/src/engine.rs`).
- Native Sigma YAML linting and dry-run log evaluation in `hanabi-server` (`crates/hanabi-server/src/sigma_service.rs`).
- Data-health-aware MITRE ATT&CK coverage classification cross-referencing rules against live agent `schema_counts` (`crates/hanabi-server/src/sigma_service.rs`).
- Deterministic 15-minute alert clustering, analyst triage dispositions, Ed25519 agent cross-authentication, and outbound Webhook / Splunk HEC sinks.

The items below capture the gaps and high-leverage upgrades identified from AxoDetect, AxoRouter, and the AxoConsole UI.

---

## 2. Axoflow Platform & UI Architecture Summary

AxoConsole unifies four pipeline stages under a single control plane:
`COLLECT (AxoEdge)` -> `PROCESS & DETECT (AxoRouter + AxoDetect)` -> `STORE (AxoStore + AxoLake)` -> `ROUTE (SIEM / Object Storage / Analytics / AI Agents)`.

### Observed AxoConsole Visual & Layout Patterns
- **Shell & Theme:** Deep navy left sidebar (`#0F152B`) with a high-contrast orange (`#FF6B00`) active left-accent bar, crisp white workspace cards (`1px` cool-gray borders) in operational views, cobalt blue (`#1D5CE5`) primary action buttons, and a dark-canvas (`#0A0E1B`) live-flow hero dashboard.
- **Navigation Structure:**
  - *Core:* `Dashboard`, `Analytics`, `Search Logs`, `Flows`, `Detection` (with sub-tabs: `Coverage Matrix`, `Rules`, `Policies`, `Finding Flows`, `AI Analysts`).
  - *Infrastructure:* `Topology`, `Sources`, `Routers`, `Destinations`, `Provisioning`, `Rehydration`.
  - *System:* `Alerting`, `Activity Logs`, `Settings`.
- **Top Header Bar:** Breadcrumb path (e.g., `Detection > Coverage Matrix`), global search bar with `Cmd+K` shortcut, notification bell, and profile menu.

### Visual Reference Screenshots (Axoflow CDN)
- **AxoConsole Platform Architecture Diagram:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/6aa3aca473c56e0b83ff8348_7bbd55907765354bd8a1d03010215f7e_Hero-Axoflow-Platform.avif`
- **Detection Coverage Matrix Main View (KPI strip + ATT&CK grid):**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/6a9952c8586a2d690f16f6ad_Detection%20-%20Main.webp`
- **Relevant Data & Top Sources by Alert Volume:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/6a995d581b4fae54aa144c5e_a93bd539c0bd89df5cf4dd3952faa0ea_stable-ground-snippet.webp`
- **Technique Detail View (`T1098` + sub-techniques + status cards):**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/6a995ef60271f297cc22b82a_stable-ground-top.webp`
- **Enterprise ATT&CK Matrix Close-up:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/6a9962e7b042d47f502ca06f_Screenshot%202026-09-03%20at%2014.06.13.webp`
- **Dark-Mode Live Flow Hero Dashboard:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/69e090ccb6b746901b507ab8_55c974597d4e11773118be41f17cab25_Dashboard%20-%20Axoflow.webp`
- **Sources Inventory & Create Source Drawer:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/69ca818a2e2784ad602f0948_sources%20260328.webp`
- **Flow Builder & Live "Test Process" Tapper:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/69e0ad20985810eb592cd531_labeled%20logs%20260410.png`
- **Flow Parse Step with Normalized Schema Autocomplete:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/69e0c0eaf69a092c49d5b34d_Axoflow%20parse.webp`
- **Flow Metrics Reduction Funnel (`panos-splunk`):**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/69df935afe7693d144cc6f3a_80c0c2643169df1ddd6e4e3c395c3c42_panos-splunk%20-%20Metrics%20-%20Axoflow.webp`
- **Interactive Topology Graph:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/69e6386b15d68266908edcf1_Topology%20-%20Axoflow.webp`
- **Host Metrics & Health + Alerts Drawer:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/69e8b895ff6df15b4a369e2f_Metrics%20%26%20Health%20with%20alerts-%20Axoflow.webp`
- **Search Logs (Histogram + Field Facets):**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/69e8b76c1a604aeab275d2c5_Search%20Logs%20-%20Axoflow.webp`
- **Router Overview, Labels & Services:**  
  `https://cdn.prod.website-files.com/67a351e1fd0f1e477a980e46/6a82c4bbcfdc264642752d37_Labels%20images%2020260817.webp`

---

## 3. Feature Improvements Roadmap

### P0 — Implemented Backend Capabilities

1. **First-Class Sigma Filter Rules & Suppression Policies ("Policies")**
   - PostgreSQL stores Sigma filters in `rules` using `kind=filter`. The server lists and creates policies under `/api/v1/policies` and updates them through rule CRUD.
   - `POST /api/v1/clusters/{id}/suppression-draft` generates reviewable YAML from the cluster and its latest matched fields. The prototype shows the draft workflow in the cluster inspector.

2. **Schema Drift Detection, Parser Health %, & Expanded ATT&CK Coverage States**
   - `GET /api/v1/coverage` includes `partial` and `data_ready_no_rule` alongside the three MVP states, with parser health and drift warnings. Use `preset` for weighting and `format=csv` for CSV export. The JSON response includes both technique and schema health details.

3. **Discovered Sources Inventory & "Relevant Data" Mapping**
   - `GET /api/v1/sources` aggregates discovered telemetry with schema, format, source metadata, rates, parser health, relevant rules, and 24-hour alert volume.

4. **Live Sample Tap & Correlation Dry-Run Testing**
   - `POST /api/v1/agents/{agent_id}/sample-tap` applies a bounded per-agent capture override. `GET /api/v1/samples` can filter by schema or agent.
   - `POST /api/v1/rules/test` evaluates inline YAML or stored rule IDs against log lines. It returns decoded JSON, per-rule matched fields, suppression state, and correlation details when applicable. The prototype’s opt-in server mode exercises lint and dry-run against the real backend.

5. **Configurable `rsigma` Processing Pipelines & Field Aliases**
   - `/api/v1/pipelines` serves built-in pipeline metadata, custom pipelines, bindings, and aliases. Custom YAML can be validated at `/api/v1/pipelines/validate` and routing can be updated through `PUT /api/v1/pipelines/routing`. Agents receive routing configuration in the versioned rule bundle.

### P1 — AxoRouter-Inspired Routing, Governance & Observability Features

6. **Policy-Based "Finding Flows" (Upgrading Outbound Sinks)**
   - *Current state:* Outbound `sinks` only filter by `min_severity`.
   - *Improvement:*
     - Evolve sinks into **Finding Flows** supporting routing predicates (`severity`, `pack_name`, `mitre_tactic`, `detected_schema`, `entity_key`) to fan out to multiple destinations (e.g., Critical -> PagerDuty / AI SOC webhook, High -> Slack, All -> Splunk HEC / archival webhook) with per-flow delivery latency, success/failure counters, and dead-letter visibility.

7. **Rule Version History, Diff & Rollback**
   - *Improvement:* Persist immutable revisions in a `rule_versions` table on every YAML or status update to support audit trails, side-by-side YAML diffs, and one-click rollback across the agent fleet.

8. **Time-Series Heartbeat Rollups & Noise-Reduction Funnel**
   - *Improvement:* Persist periodic heartbeat metric rollups (1m/5m buckets in PostgreSQL) to power 24h EPS charts, alert trend deltas (`vs 7d average`), dropped-alert spike detection, and an end-to-end **Reduction Funnel** (`Events Ingested -> Raw Sigma Matches -> 15m Alert Clusters -> Outbound Sink Notifications`).

9. **Optional Edge Pre-Filtering & Disk-Backed Spooling (AxoRouter-lite)**
   - *Improvement:* Support per-agent drop/allow pre-filter expressions (discarding noisy non-security traffic before `rsigma` evaluation) and optional bounded disk spooling on `hanabi-agent` during extended `hanabi-server` outages.

---

## 4. Web Design & UI Upgrades (`design/index.html` -> `web/`)

Open [`design/index.html`](../design/index.html) directly to review the interactive prototype with sample data. The alert stream, fleet actions, policy and pipeline edits, exports, and sink tests are browser previews. The time-series charts, topology, and funnel illustrate the proposed operational views. Policy-based routing and sink delivery rollups are roadmap items. The current sink UI follows the server's minimum-severity contract.

For real rule lint and dry-run, start `hanabi-server` with `--web-dist-dir design` and open `/index.html?workbench=server` on its origin. The editor submits the current YAML to `POST /api/v1/rules/lint` and sends YAML and input lines to `POST /api/v1/rules/test`. The rest of the prototype uses its sample data, including the rule catalog and saved drafts. See the [server README](../crates/hanabi-server/README.md#http-api-endpoints) for current endpoints.

The production `web/` app and its REST and SSE integration remain to be built. The planned Mantine dashboard builds on the following designs.

1. **High-Signal Visual KPI Strip & Time-Series Charts (`@mantine/charts`)**
   - Replace text-only KPI cards on `Overview` and `ATT&CK Matrix` with AxoDetect's 3-card analytical header:
     - **Coverage Donut Card:** Weighted % covered with `Healthy`, `Partial / No Telemetry`, `Data Source Ready`, and `Disabled` breakdown.
     - **24h Alerts Stacked Bar Card:** Hourly/daily severity distribution (`Critical`, `High`, `Medium`) with trend delta.
     - **Pipeline Health Card:** Aggregate health %, live EPS, active schemas/parsers, and drift/degraded warnings.
   - Add a **clickable time-bucket histogram** above the `Live Alerts` table and **mini EPS sparklines** on each Agent Fleet card.

2. **Interactive Pipeline Topology & Reduction Funnel Widget**
   - Add a visual **Sources -> `hanabi-agent` (`rsigma`) -> Clusters / Outbound Sinks** topology view (with per-edge EPS/format badges) and a **Reduction Funnel** ribbon showing raw log volume reduction from ingestion to triaged clusters.

3. **Redesigned ATT&CK Matrix Tiles & Technique Detail Drilldown**
   - Upgrade matrix cells from flat tinted boxes to **top-accent-border cards** (`3px` top stripe for coverage status) with compact footer indicators: **data-source-ready icon**, **24h alert bell count**, and **rule count**.
   - Replace the static summary footer with a rich **Technique Detail Drawer / View** containing sub-technique pills (e.g., `T1059.001`, `.002`, `.004`), MITRE description, live matching sources + EPS, 24h alerts, and a **`+ Create Rule for <Technique>`** CTA pre-populating Sigma YAML metadata.

4. **Unified Split-Pane Rule Workbench with Inline Live Tap / Dry-Run**
   - Merge the separate `Sigma Rules` and `Dry-Run Tester` workflows into a split/collapsible workbench (modeled after AxoRouter's `Process | Test Process` layout) so detection engineers can browse rules, edit YAML with live `rsigma` lint diagnostics, and inspect `Raw Input -> Decoded Schema -> Matched Fields` in one screen.

5. **Consolidated Navigation Hierarchy & Stronger Brand Identity**
   - Consolidate the 9 flat sidebar links into logical sections with horizontal sub-tabs:
     - **Operate:** `Overview`, `Live Alerts`
     - **Detection:** `Coverage Matrix | Sigma Rules | Suppression Policies | Finding Flows`
     - **Pipeline & Fleet:** `Topology | Sources | Agents | Enrollment | Global Settings`
   - Style the active sidebar item with a dark-slate highlight and a warm **Hanabi amber/orange left accent bar** (`#F59E0B` / `#EA580C`) paired with the existing firework brand mark, replacing generic full-fill blue pills.

6. **Two-Tone Key-Value Capsule Chips & Tokenized Search**
   - Upgrade plain monospace pills in alert tables, agent cards, and drawers to split **two-tone key-value capsules** (e.g., `host | FIN-WS042`, `schema | ecs_windows`, `pack | euc-windows`) where clicking any capsule appends that filter token (`schema:ecs_windows`) into the table search bar.
