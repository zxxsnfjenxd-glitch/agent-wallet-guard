# agent-wallet-guard

Offline policy gate for AI-agent EVM transactions **and EIP-712 typed-data
signature requests**. An agent proposes a transaction (or a permit to sign);
this judges it against your policy **before** anything is signed. No network,
no keys, no signing — it only returns `allow` / `warn` / `deny` with
machine-readable reasons. Single file, Python 3 stdlib only, zero dependencies.

## Why

Agents with wallets get prompt-injected, hallucinate recipients, and sign
unlimited approvals. The expensive mistakes are deterministic and catchable
before signing:

- **Transactions**: unlimited `approve` / `increaseAllowance`, EIP-2612
  `permit`, `setApprovalForAll`, denylisted recipients/spenders, per-tx and
  per-day native-value caps, token-amount caps, wrong chain, contract
  creation, opaque `multicall` / Universal Router `execute` batches, unknown
  selectors, malformed calldata, recipient/spender/function allowlists.
- **Fail-closed input handling** (new in v0.3): truncated calldata for a
  known selector (e.g. a bare `approve` selector with no spender/amount)
  is denied instead of waved through; swap output recipients face the
  same denylist/allowlist and amount-in cap as transfers; a malformed
  policy (e.g. `denied_recipients` written as a bare string, an invalid
  address entry, a non-integer cap) denies with `bad_policy` instead of
  silently disabling the check; a recognized permit type with no
  readable amount entries is denied; bool/float `value_wei` is rejected
  (no silent truncation), hex-string values are accepted.
- **Signature requests** (new in v0.2): Permit2 `PermitSingle` / `PermitBatch`
  / `PermitTransferFrom` / `PermitBatchTransferFrom` and EIP-2612 `Permit`
  typed data — unlimited amounts (incl. Permit2's uint160 max), amount caps
  (per-entry and batch total), spender denylist/allowlist, domain `chainId`
  and `verifyingContract` checks, over-long permit TTL / `sigDeadline`,
  already-expired permits, and unknown `primaryType`s (warn by default,
  because an unrecognized signature's effect is unjudged).

## Usage

```bash
# Judge a transaction
python3 agent_wallet_guard.py --tx examples/tx-unlimited-approve.json \
    --policy examples/policy.json
# -> verdict: deny (unlimited_approval), exit code 2

# Judge an EIP-712 typed-data payload before signing it
python3 agent_wallet_guard.py --typed-data examples/typed-data-permit2-unlimited.json \
    --policy examples/policy.json
# -> verdict: deny (unlimited_approval, permit_ttl_too_long), exit code 2
```

Exit codes: `0` allow, `1` warn (route to a human), `2` deny, `3` bad input.
Wire it into any agent loop: only sign when the exit code is 0. Input can
also come from stdin (`--tx -` / `--typed-data -`).

Tx JSON: `{to, value_wei, data, chain_id}`.
Typed-data JSON: `{domain: {name, chainId, verifyingContract}, primaryType,
message}` (the `eth_signTypedData_v4` shape).
Policy JSON: see `examples/policy.json` — caps, allow/deny lists, allowed
chains/functions, approval caps, `unknown_selector` / `opaque_batch` /
`unknown_typed_data` handling (`warn` or `deny`), and
`max_permit_ttl_seconds` (default 30 days).

As a library:

```python
from agent_wallet_guard import evaluate, evaluate_typed_data
result = evaluate(tx_dict, policy_dict, spent_today_wei=0)
result = evaluate_typed_data(typed_data_dict, policy_dict)
# -> {"verdict": ..., "reasons": [{"code", "severity", "detail"}], "decoded": ...}
```

## Limitations (read before trusting it)

- Heuristic, offline, and **not a security audit**. It decodes a small table
  of well-known selectors and permit shapes; anything else is `warn`/`deny`
  per policy, never silently allowed (unless you configure it that way).
- No transaction simulation, no balance/allowance lookups, no signature or
  domain-separator verification — it judges the payload you hand it. If the
  agent can lie about the payload, the gate can't help; feed it the exact
  bytes/payload that will be signed.
- Amount caps are in raw token units; it does not know token decimals or
  prices. Set caps per policy accordingly.
- `personal_sign` / raw-hash signing is not covered yet — treat any such
  request from an agent as `warn` at minimum in your own loop.

## Tests

```bash
python3 -m unittest discover -s tests -v   # 52 tests
```

## Monetization / 路线

This tool is free and open source (MIT). Planned sustainability, crypto-only:

- **Donations in crypto** (addresses in the Support section below;
  no fiat, no KYC-based payout rails).
- **Hosted policy-check API billed per check in USDC** (x402-style
  pay-per-call): same deterministic engine, managed policies, audit log of
  verdicts — for agent platforms that don't want to self-host. The local
  CLI stays free.
- Roadmap: `personal_sign` heuristics, Seaport/order typed-data inspection,
  Solana instruction gate.

## Disclosure

Built with AI assistance (code, tests, and docs were AI-generated and then
test-verified); disclosed here rather than hidden. Review the single source
file yourself before putting it in front of a signer — it's short on purpose.

Status: v0.3.0 prepared locally (v0.2.0 was published on GitHub;
v0.3.0). MIT licensed.

---

# 中文说明

agent-wallet-guard 是给 AI agent 钱包用的**离线策略门**：agent 提出一笔 EVM
交易、或一个要签名的 EIP-712 typed-data（Permit2 / EIP-2612 permit），它在
**签名之前**按你的 policy JSON 判定 `allow` / `warn` / `deny` 并给出机器可读
的原因。不联网、不碰私钥、不签名，只做判断。单文件、Python 3 标准库、零依赖。

它拦的是 agent 最贵的几类错误：无限 `approve`、`setApprovalForAll`、permit
盗币签名（含 Permit2 uint160 上限的"无限额度"、批量 permit 总额超限、超长
有效期）、黑名单收款方/spender、单笔与单日限额、错链、部署合约、不透明的
`multicall` 批量调用、未知 selector / 未知 typed-data 类型（默认 warn，
因为看不懂的签名不能默认放行）。

用法见上：`--tx` 判交易，`--typed-data` 判签名请求；退出码 `0` 放行、
`1` 转人工、`2` 拒绝、`3` 输入错误。agent 循环里只在退出码为 0 时签名即可。

局限（如实说明）：这是启发式离线检查，**不是安全审计**；不做交易模拟、
不查余额/授权、不验签名与 domain separator；金额上限是代币原始单位
（不懂 decimals 和价格）。喂给它的必须是最终要签的那份 payload，
agent 若能谎报 payload，门也救不了。

变现路径：开源免费（MIT）+ 接受**加密货币捐赠**（地址见下方捐赠支持，
不走法币/KYC 通道）+ 计划做 **USDC 按次付费的托管策略检查 API**
（x402 风格），本地 CLI 保持免费。

披露：本项目由 AI 辅助生成代码、测试与文档，并经测试验证；在此明示。
上签名器之前请自己审一遍源码——它故意写得很短。

状态：v0.3.0 已发布到 GitHub。MIT 许可。

## Support / Donations 捐赠支持

If this tool saved you time or money, a crypto tip is welcome — it
funds further maintenance. / 如果这个工具帮你省了时间或钱，欢迎加密
货币打赏，支持后续维护。

- **USDC / USDT on Base** (EVM): `0xA1F1941506de0ba53f35EEF613EEB40AB5a38CAf`
- **USDT on TRON (TRC-20)**: `TDu5so5PQ1myMa8BCm77onFMkUWFXh3ie2`

Please double-check the chain before sending — funds sent on the
wrong chain may be unrecoverable. / 发送前请核对链，错链转账可能
无法找回。
