# agent-wallet-guard — 发布包（未发布 / NOT PUBLISHED）

> 本文件只是发布前的准备材料。未经用户批准，不推送、不建仓、不发布。
> 收款只收加密货币：捐赠地址由用户在发布时提供，发布前不写任何地址。

## GitHub 仓库建议

- **仓库名**：`agent-wallet-guard`
- **Description（英文，GitHub 上限 350 字符）**：
  `Offline policy gate for AI-agent EVM wallets: judge a tx or EIP-712 Permit2/permit signature request against your policy before signing. Blocks unlimited approvals, denylisted spenders, cap breaches, wrong chain. allow/warn/deny + exit codes, stdlib only.`
- **Topics**：`ai-agents` `evm` `ethereum` `wallet-security` `permit2`
  `eip-712` `policy-engine` `cli` `python` `no-dependencies`
- **License**：MIT（已有 LICENSE）
- **默认分支**：`main`；建议开启 Issues，关闭 Wiki/Projects（小工具用不上）

## 发布说明 / Release notes（v0.2.0 草稿）

### agent-wallet-guard v0.2.0

A deterministic, offline policy gate that sits between an AI agent and its
signer. It judges the exact transaction — or typed-data payload — the agent
wants signed, and returns `allow` / `warn` / `deny` with machine-readable
reasons and exit codes (`0/1/2`, `3` = bad input). No network, no keys,
stdlib only.

**New in v0.2**
- **EIP-712 typed-data inspection** (`--typed-data`): Permit2 `PermitSingle` /
  `PermitBatch` / `PermitTransferFrom` / `PermitBatchTransferFrom` and
  EIP-2612 `Permit`. Catches unlimited amounts (including Permit2's uint160
  max), per-entry and batch-total amount caps, spender denylist/allowlist,
  domain `chainId` / `verifyingContract` checks, over-long permit TTL and
  `sigDeadline` (`max_permit_ttl_seconds`, default 30 days), expired permits,
  and unknown `primaryType`s (`unknown_typed_data`: warn by default).
- `--version`; examples reformatted; new
  `examples/typed-data-permit2-unlimited.json` demo.

**Already in v0.1**
- Transaction gate: unlimited `approve`/`increaseAllowance`, EIP-2612
  `permit` calldata, `setApprovalForAll`, recipient/spender denylists and
  allowlists, per-tx/per-day value caps, token-amount caps, chain allowlist,
  contract-creation block, opaque `multicall`/`execute` handling, unknown
  selectors, function allowlist, malformed-calldata rejection.

**Honest limits**: heuristic and offline, not a security audit; no
simulation, no balance/allowance lookups, no signature verification; caps
are raw token units. See README "Limitations".

中文：离线策略门，挡在 AI agent 和签名器之间。v0.2 新增 EIP-712 签名请求
检查（Permit2/EIP-2612：无限额度、批量总额、spender 黑白名单、domain 链与
合约、超长有效期、未知类型默认 warn）；交易检查同 v0.1。局限见 README。

## CHANGELOG

### v0.2.0 — 2026-12-18（本地，未发布）
- 新增 EIP-712 typed-data 检查：`evaluate_typed_data()` + CLI `--typed-data`
  （Permit2 四种 permit 形状 + EIP-2612 Permit + 通用 spender/amount 兜底）
- 无限额度识别含 Permit2 uint160 上限；批量 permit 总额对 cap 检查
- 新增 policy 字段 `unknown_typed_data`（默认 warn）、
  `max_permit_ttl_seconds`（默认 30 天）；向后兼容
- 新增 `--version`（0.2.0）；README 中英双语（变现路径/AI 披露/局限）
- 测试 23 → 37，全部通过；typed-data demo 实测 deny（exit 2）

### v0.1.0 — 2026-12-18（本地，未发布）
- 首版：EVM 交易策略门（approve/permit/setApprovalForAll/黑白名单/单笔+
  单日限额/错链/合约创建/opaque multicall/未知 selector），23 测试

## 发布检查清单（发布前逐项确认，需用户批准后执行）

- [ ] 用户明确批准发布（建仓/推送），并提供加密捐赠地址（发布时才写进 README）
- [ ] `python3 -m unittest discover -s tests -v` 全部通过（当前 37/37）
- [ ] 两个 demo 各跑一次：`--tx` 与 `--typed-data` 示例均应 deny / exit 2
- [ ] README 示例命令可直接复制运行；版本号一致（0.2.0，`--version` 可查）
- [ ] LICENSE 版权行确认（年份/署名是否要改）
- [ ] 仓库无敏感信息：无 token、无个人路径、无 `__pycache__`（已有 `.gitignore`）
- [ ] 填 Description 与 Topics（见上）
- [ ] 打 tag `v0.2.0` 并贴上方发布说明
- [ ] 发布后回链检查：README 渲染、topics 生效、clone 后测试可跑
- [ ] 变现后续（不在发布动作内）：USDC 按次 API 需另行批准再建
