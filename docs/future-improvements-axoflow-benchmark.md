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

### P0 — High-Leverage `rsigma` & Detection Engineering Features

1. **First-Class Sigma Filter Rules & Suppression Policies ("Policies")**
   - *Current state:* `hanabi-agent` already loads `coll.filters` into `SigmaCollection` (`crates/hanabi-agent/src/engine.rs`), while `extract_rule_metadata` (`crates/hanabi-server/src/sigma_service.rs`) only persists `rules` and `correlations`.
   - *Improvement:*
     - Support native Sigma `filter` documents as managed Suppression Policies in PostgreSQL (`rules` rule-kind column or dedicated `suppression_policies` table).
     - Add a **"Create Suppression Filter"** workflow inside the Cluster Inspector Drawer when an analyst resolves a cluster as `false_positive` or `benign`, pre-generating a scoped Sigma `filter` YAML snippet from `matched_fields` and `entity_key`.

2. **Schema Drift Detection, Parser Health %, & Expanded ATT&CK Coverage States**
   - *Current state:* `compute_attack_coverage` (`crates/hanabi-server/src/sigma_service.rs`) produces three states (`active_healthy`, `enabled_no_telemetry`, `disabled_only`) from binary schema presence.
   - *Improvement:*
     - Track per-schema **parse success rate** (`1 - parse_errors / events`) and **schema drift / silent-source alerts** (e.g., an active schema drops to 0 EPS or stops emitting fields required by enabled Sigma rules).
     - Add a **`data_ready_no_rule`** ("Data Source Ready") state when live telemetry for a technique is actively streaming even though no rule is enabled yet, plus a **`partial`** state when some rules for a technique have telemetry and others do not.
     - Add **Industry / Pack weighting presets** and **Export Report** (JSON/CSV) on `GET /api/v1/coverage`.

3. **Discovered Sources Inventory & "Relevant Data" Mapping**
   - *Current state:* Agents report aggregate `format_counts` and `schema_counts`, but there is no source-centric inventory linking sources to rules and alert volume.
   - *Improvement:*
     - Aggregate discovered sources (`schema`, `format`, `source_type`, extracted `host`/`vendor`/`product`) into a **Sources** view showing live EPS, parser health %, clickable active Sigma rule tags running on that source, and **Top Sources by Alert Volume**.

4. **Live Sample Tap & Correlation Dry-Run Testing**
   - *Current state:* `test_rules_against_logs` (`crates/hanabi-server/src/sigma_service.rs`) only evaluates pasted sample strings and disables correlation (`build_hanabi_router(&combined, false)`).
   - *Improvement:*
     - Add an optional, bounded, on-demand sample tap buffer per schema on `hanabi-agent` so detection engineers can inspect real live `Raw Input -> Decoded/Classified JSON -> Matched Fields` directly inside the Rule Workbench.
     - Enable testing multi-event **correlation rules** (`enable_correlation = true`) in `POST /api/v1/rules/test`.

5. **Configurable `rsigma` Processing Pipelines & Field Aliases**
   - *Current state:* `build_hanabi_router` (`crates/hanabi-common/src/decode.rs`) hardcodes three built-in pipelines (`ecs_windows`, `ecs_linux`, `sysmon`) with empty `aliases`.
   - *Improvement:*
     - Manage pipeline bindings, built-in presets, and custom field-mapping YAML pipelines from `hanabi-server` (delivered in the rule bundle) so teams can normalize vendor-specific or OCSF/OTel schemas into standard Sigma fields without agent code changes.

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

Targeting the Mantine v8 design prototype in `design/index.html` and the upcoming `web/` React + TypeScript + Mantine implementation:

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
