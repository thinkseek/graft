---
name: Graft Sub-Issue (Evidence + Unique Verification Formula)
about: Create a semantically clear, evidence-backed sub-issue with the unique V0∧V1∧V2∧V3 verification formula
title: "[SUB] <area>: <concise imperative product effect>"
labels: ["type:sub"]
---

## 归属与依赖关系
- **Parent Epic**: `#<epic-number>`
- **CAP / Pain 映射**: `CAP-XX` / `P0X`
- **阶段**: `Phase 0 | Phase 1 | Phase 2`
- **Depends-On**: `none` (或 `#<num>`)
- **Blocks**: `none` (或 `#<num>`)

## 现状实证（证据链）
- 精确锚定当前源码 `path/to/file.go:Lxx-Lyy` 或实测现象（严禁臆测）。

## 目标与验收边界
- **做什么（最终产品/契约效果）**：
- **不做什么（显式非目标，防膨胀）**：
- **封闭 ADT / API / 平面边界约束**：

## 唯一验证公式（必须 100% 满足方可关闭，见 `docs/VERIFICATION.tree.md`）
- **V0（必过）**: `./scripts/check.sh` 退出 `0`
- **V1（按域）**: `N/A` 或 `./scripts/run-git-suite.sh --mode httpd`（必要时 `--mode all` / `--mode reftable`）
- **V2（唯一确定性证明）**: `go test -race -count=1 -v -run '^TestIssue<N>_<Slug>$' ./...` 退出 `0`（必须经由真实生产入口并随本 PR 永久入仓）
- **V3（实证增量）**: `N/A` 或真实 `nwverse/persona` 改前 → 改后量化指标
