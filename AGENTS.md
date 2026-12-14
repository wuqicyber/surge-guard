# AGENTS.md

`surge-guard` 是一个 macOS 侧 Surge 断网保护与受控启动工具链（Swift + C launcher + SwiftBar 集成）。

> 单一真源（`CLAUDE.md` / `GEMINI.md` 仅作薄指针）；通用工程红线见全局规则。运行契约以 [README.md](./README.md) 为准，各子系统完整安全不变量已整理到 [docs/contracts.md](./docs/contracts.md)，改对应模块前按需展开。

## Source Map

- `Sources/SurgeGuardCore`: configuration validation, native readiness probes, bounded system commands, PF rules, status freshness, `AtomicFile` and `EventFile`.
- `Sources/CPcap`: SDK bridge to macOS system `libpcap` (no external deps).
- `Sources/SurgeGuard`: privileged daemon, CLI and SwiftBar menu renderer.
- `Sources/SurgeGate`: unprivileged application startup/session/shutdown service.
- `Sources/SurgeLaunch`: fixed set-group (`2755`, `root:_surge_guard`) C launcher for signed `Surge.app` under `persistent_tcp`.
- `integrations/swiftbar`: thin menu/recovery plugins invoking the installed renderer.
- `scripts/install-user.sh`: user service/plugin installer (never run with `sudo`).
- `Tests/SurgeGuardTests` & `Tests/SurgeLaunchTests`: standalone Swift + C regression suites (no live firewall mutation or app quits).

## Global Security Red Lines (Always Apply)

- **PF isolation & fail-closed**: all PF changes stay inside anchor `io.github.surge-guard` (never globally disable PF or flush all state); route/policy/interface/signature errors always fail closed and never turn into ready/absent-route.
- **Privilege drop & no secret leaks**: drop privileges before running user-owned Surge CLI; never commit real profiles, node credentials, private configs, machine paths or diagnostic bundles.
- **Honest verification**: a condition check, running collector, unit test, or build pass is never proof of live PF protection or no-bypass coverage.
- **Optional multi-machine release sync**: after authorized `git push origin main` and local verification, if `~/.local/bin/fleet-sync` is installed on the machine that made the change, publish the release metadata from that machine via `fleet-sync publish surge-guard --title "..." --changelog "..." --notes "..." --mark-installed` (keep all titles/changelogs/notes strictly generic — never include private domains, policy groups, proxy nodes, tokens, or local paths).

## Validation & Gate Table

| Scope | Enforcing Command / Reference |
| --- | --- |
| Full local/CI gate (Swift tests, C launcher `-Werror`, release `-warnings-as-errors`, lock checks, CLI/JSON & SwiftBar shell checks, `git diff --check`) | `./scripts/check.sh` |
| Authorized live tests & test ledger | [docs/acceptance.md](./docs/acceptance.md)、[docs/verification.md](./docs/verification.md) |

## Subsystem Contracts (Load On Demand)

| Changing Area | Read Before Editing |
| --- | --- |
| PF rules, readiness probes, route/policy validation | [docs/contracts.md §1](./docs/contracts.md#1-pf-scope-readiness-probes--policy-validation) |
| `AtomicFile`, `EventFile`, `Command` FDs, `flock`, offline recovery / PF repair | [docs/contracts.md §2](./docs/contracts.md#2-state-files-fds-event-logs--offline-recovery) |
| Nettop egress observer & `libpcap` packet recorder | [docs/contracts.md §3](./docs/contracts.md#3-passive-egress-observation--packet-recorder)、[docs/packet-audit.md](./docs/packet-audit.md) |
| `persistent_tcp`, `allow_lan_tcp`, Apple USB NCM / CoreDevice | [docs/contracts.md §4](./docs/contracts.md#4-persistent_tcp--allow_lan_tcp)、[docs/native-tunnel.md](./docs/native-tunnel.md) |
| `SurgeGate` locks/launch/shutdown & `SurgeLaunch` C launcher | [docs/contracts.md §5](./docs/contracts.md#5-surgegate--surgelaunch) |
| Cross-boot `os-update-begin` / `os-update-end` maintenance | [docs/contracts.md §6](./docs/contracts.md#6-cross-boot-os-update-maintenance) |
