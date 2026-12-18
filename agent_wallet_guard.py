#!/usr/bin/env python3
"""agent-wallet-guard: offline policy gate for AI-agent EVM transactions
and EIP-712 typed-data signature requests (Permit2 / EIP-2612 permits).

An agent proposes a transaction (or a typed-data payload to sign) as JSON;
this checks it against a policy JSON and returns allow / warn / deny with
machine-readable reasons. No network, no keys, no signing -- it only judges.
Zero dependencies.

Exit codes: 0 = allow, 1 = warn (needs human), 2 = deny, 3 = bad input.
"""
import argparse, json, sys, time
from datetime import datetime, timezone

__version__ = "0.3.0"

# selector -> (name, arg layout)  layout chars: a=address, u=uint256, b=bool
SELECTORS = {
    "0xa9059cbb": ("transfer", "au"),
    "0x23b872dd": ("transferFrom", "aau"),
    "0x095ea7b3": ("approve", "au"),
    "0x39509351": ("increaseAllowance", "au"),
    "0xa457c2d7": ("decreaseAllowance", "au"),
    "0xa22cb465": ("setApprovalForAll", "ab"),
    "0xd505accf": ("permit", "aauuuu"),          # EIP-2612 (owner,spender,value,deadline,v,r,s truncated view)
    "0xac9650d8": ("multicall", ""),              # opaque batch: always warn/deny per policy
    "0x3593564c": ("execute", ""),                # Universal Router: opaque
    "0x12aa3caf": ("swapExactTokensForTokens", "uuxau"),  # x = path[] offset word
    "0x38ed1739": ("swapExactTokensForTokens", "uuxau"),
    "0x7ff36ab5": ("swapExactETHForTokens", "uxau"),
    "0x18cbafe5": ("swapExactTokensForETH", "uuxau"),
}
UNLIMITED = 1 << 255  # >= this is effectively infinite allowance
PERMIT2_MAX_AMOUNT = (1 << 160) - 1  # Permit2 amounts are uint160; max == unlimited
ZERO = "0x" + "0" * 40
# selector -> (amount_in arg index or None, recipient arg index) for swaps.
# The recipient is where swap output lands; it must face the same
# denylist/allowlist as a transfer destination.
SWAP_ARGS = {"0x12aa3caf": (0, 3), "0x38ed1739": (0, 3),
             "0x18cbafe5": (0, 3), "0x7ff36ab5": (None, 2)}
# primaryTypes whose message shape we understand well enough to judge
KNOWN_TYPED_TYPES = {
    "PermitSingle", "PermitBatch",                    # Permit2 allowance permits
    "PermitTransferFrom", "PermitBatchTransferFrom",  # Permit2 signature transfers
    "Permit",                                          # EIP-2612
}


def norm_addr(a):
    if not isinstance(a, str):
        return None
    a = a.strip().lower()
    if len(a) == 42 and a.startswith("0x") and all(c in "0123456789abcdef" for c in a[2:]):
        return a
    return None

def _as_int(v):
    """int(v) for ints / decimal or 0x strings, else None. Bools rejected."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v.strip(), 0)
        except ValueError:
            return None
    return None


def validate_policy(policy):
    """Policy shape errors. A typo'd policy must fail closed, never
    silently disable a check (e.g. denied_recipients written as a bare
    string used to iterate its characters and match nothing)."""
    if not isinstance(policy, dict):
        return ["policy is not a JSON object"]
    errors = []
    for field in ("denied_recipients", "allowed_recipients"):
        v = policy.get(field)
        if v is None:
            continue
        if not isinstance(v, list):
            errors.append(f"{field} must be a list of addresses")
        else:
            for a in v:
                if norm_addr(a) is None:
                    errors.append(f"{field} contains invalid address {a!r}")
    chains = policy.get("allowed_chain_ids")
    if chains is not None and (not isinstance(chains, list)
                               or any(_as_int(c) is None for c in chains)):
        errors.append("allowed_chain_ids must be a list of integers")
    for field in ("max_value_wei_per_tx", "max_value_wei_per_day",
                  "max_approval_amount", "max_token_amount_per_tx",
                  "max_permit_ttl_seconds"):
        v = policy.get(field)
        if v is not None and (_as_int(v) is None or _as_int(v) < 0):
            errors.append(f"{field} must be a non-negative integer")
    fns = policy.get("allowed_functions")
    if fns is not None and (not isinstance(fns, list)
                            or any(not isinstance(f, str) for f in fns)):
        errors.append("allowed_functions must be a list of function names")
    for field in ("unknown_selector", "opaque_batch", "unknown_typed_data"):
        if policy.get(field) not in (None, "allow", "warn", "deny"):
            errors.append(f"{field} must be allow/warn/deny")
    for field in ("deny_contract_creation", "recipient_allowlist_only",
                  "spender_allowlist_only", "allow_unlimited_approval",
                  "allow_set_approval_for_all"):
        if field in policy and not isinstance(policy[field], bool):
            errors.append(f"{field} must be true/false")
    return errors


def _addr_set(policy, field):
    v = policy.get(field)
    if not isinstance(v, list):
        return set()
    return {a for a in (norm_addr(x) for x in v) if a}


def decode_calldata(data):
    """Return dict(name, selector, args) or None for plain transfer / junk."""
    if not data or data in ("0x", ""):
        return None
    if not isinstance(data, str) or not data.startswith("0x"):
        return {"name": "malformed", "selector": None, "args": []}
    hexpart = data[2:].lower()
    if len(hexpart) < 8 or len(hexpart) % 2 or any(c not in "0123456789abcdef" for c in hexpart):
        return {"name": "malformed", "selector": None, "args": []}
    sel = "0x" + hexpart[:8]
    name, layout = SELECTORS.get(sel, ("unknown", ""))
    args, body = [], hexpart[8:]
    for i, kind in enumerate(layout):
        word = body[i * 64:(i + 1) * 64]
        if len(word) < 64:
            args.append(None); continue
        if kind == "a":
            args.append("0x" + word[-40:])
        elif kind == "b":
            args.append(int(word, 16) != 0)
        else:
            args.append(int(word, 16))
    return {"name": name, "selector": sel, "args": args,
            "truncated": bool(layout) and len(body) < len(layout) * 64}


def evaluate(tx, policy, spent_today_wei=0):
    """tx/policy are dicts. Returns {verdict, reasons:[{code,severity,detail}], decoded}."""
    reasons = []
    def add(code, sev, detail): reasons.append({"code": code, "severity": sev, "detail": detail})
    if not isinstance(tx, dict):
        add("bad_tx", "deny", "tx is not a JSON object"); tx = {}
    policy_errors = validate_policy(policy)
    if not isinstance(policy, dict):
        policy = {}
    for err in policy_errors:
        add("bad_policy", "deny", err + " (failing closed)")
    spent = _as_int(spent_today_wei)
    if spent is None or spent < 0:
        add("bad_spent_today", "deny", f"spent_today_wei invalid: {spent_today_wei!r}")
        spent = 0
    spent_today_wei = spent

    to = norm_addr(tx.get("to")) if tx.get("to") else None
    if tx.get("to") and to is None:
        add("bad_to_address", "deny", f"to is not a valid address: {tx.get('to')!r}")
    if not tx.get("to"):
        add("contract_creation", "deny" if policy.get("deny_contract_creation", True) else "warn",
            "no `to`: contract creation by an agent is blocked by default")
    raw_value = tx.get("value_wei", tx.get("value", 0))
    value = _as_int(raw_value)  # rejects bool/float (no silent truncation)
    if value is None:
        add("bad_value", "deny", f"value not an integer: {raw_value!r}"); value = 0
    if value < 0:
        add("bad_value", "deny", "negative value"); value = 0

    chains = policy.get("allowed_chain_ids")
    if isinstance(chains, list) and _as_int(tx.get("chain_id")) not in chains:
        add("chain_not_allowed", "deny", f"chain_id {tx.get('chain_id')} not in {chains}")

    deny_to = _addr_set(policy, "denied_recipients")
    allow_to = _addr_set(policy, "allowed_recipients")
    if to and to in deny_to:
        add("recipient_denied", "deny", f"{to} is on the denylist")
    if to and policy.get("recipient_allowlist_only") and to not in allow_to:
        add("recipient_not_allowlisted", "deny", f"{to} not in allowed_recipients")

    cap = policy.get("max_value_wei_per_tx")
    if _as_int(cap) is not None and value > _as_int(cap):
        add("value_over_per_tx_cap", "deny", f"value {value} wei > per-tx cap {cap}")
    daily = policy.get("max_value_wei_per_day")
    if _as_int(daily) is not None and spent_today_wei + value > _as_int(daily):
        add("value_over_daily_cap", "deny",
            f"spent today {spent_today_wei} + {value} > daily cap {daily}")

    decoded = decode_calldata(tx.get("data", "0x"))
    if decoded:
        name, args = decoded["name"], decoded["args"]
        allowed_fns = policy.get("allowed_functions")
        if name == "malformed":
            add("malformed_calldata", "deny", "calldata is not valid hex / too short")
        elif decoded.get("truncated"):
            # e.g. a bare approve selector: spender/amount unreadable, so
            # the approval checks below would see None and wave it through.
            add("truncated_calldata", "deny",
                f"{name}() calldata is shorter than its argument layout")
        elif name == "unknown":
            sev = policy.get("unknown_selector", "warn")
            if sev in ("warn", "deny"):
                add("unknown_selector", sev, f"selector {decoded['selector']} not recognized")
        elif allowed_fns is not None and name not in allowed_fns:
            add("function_not_allowed", "deny", f"{name}() not in allowed_functions")
        if name in ("multicall", "execute") and policy.get("opaque_batch", "warn") in ("warn", "deny"):
            add("opaque_batch", policy.get("opaque_batch", "warn"),
                f"{name}() batches sub-calls this gate cannot inspect")
        # approval-family checks: spender is args[0] (permit: args[1]), amount next
        spender = amount = None
        if name in ("approve", "increaseAllowance") and len(args) >= 2:
            spender, amount = args[0], args[1]
        elif name == "permit" and len(args) >= 3:
            spender, amount = args[1], args[2]
        if spender is not None:
            if spender in deny_to:
                add("spender_denied", "deny", f"spender {spender} is on the denylist")
            if policy.get("spender_allowlist_only") and spender not in allow_to:
                add("spender_not_allowlisted", "deny", f"spender {spender} not allowlisted")
            acap = policy.get("max_approval_amount")
            if amount is not None and amount >= UNLIMITED:
                sev = "allow" if policy.get("allow_unlimited_approval") else "deny"
                if sev == "deny":
                    add("unlimited_approval", "deny", f"{name} amount is effectively unlimited")
            elif _as_int(acap) is not None and amount is not None and amount > _as_int(acap):
                add("approval_over_cap", "deny", f"{name} amount {amount} > cap {acap}")
        if name == "setApprovalForAll" and len(args) >= 2 and args[1] is True:
            if not policy.get("allow_set_approval_for_all"):
                add("set_approval_for_all", "deny",
                    f"setApprovalForAll({args[0]}, true) grants the whole collection")
            if args[0] in deny_to:
                add("spender_denied", "deny", f"operator {args[0]} is on the denylist")
        if name in ("transfer", "transferFrom"):
            dest = args[0] if name == "transfer" else (args[1] if len(args) > 1 else None)
            amt = args[1] if name == "transfer" else (args[2] if len(args) > 2 else None)
            if dest in deny_to:
                add("recipient_denied", "deny", f"token recipient {dest} is on the denylist")
            if policy.get("recipient_allowlist_only") and dest and dest not in allow_to:
                add("recipient_not_allowlisted", "deny", f"token recipient {dest} not allowlisted")
            tcap = policy.get("max_token_amount_per_tx")
            if _as_int(tcap) is not None and amt is not None and amt > _as_int(tcap):
                add("token_amount_over_cap", "deny", f"token amount {amt} > cap {tcap}")
        if decoded["selector"] in SWAP_ARGS:
            amt_idx, dest_idx = SWAP_ARGS[decoded["selector"]]
            dest = args[dest_idx] if len(args) > dest_idx else None
            amt = args[amt_idx] if amt_idx is not None and len(args) > amt_idx else None
            if dest in deny_to:
                add("recipient_denied", "deny", f"swap recipient {dest} is on the denylist")
            if policy.get("recipient_allowlist_only") and dest and dest not in allow_to:
                add("recipient_not_allowlisted", "deny", f"swap recipient {dest} not allowlisted")
            tcap = policy.get("max_token_amount_per_tx")
            if _as_int(tcap) is not None and amt is not None and amt > _as_int(tcap):
                add("token_amount_over_cap", "deny", f"swap amountIn {amt} > cap {tcap}")

    sevs = {r["severity"] for r in reasons}
    verdict = "deny" if "deny" in sevs else ("warn" if "warn" in sevs else "allow")
    # JSON-safe decoded (big ints -> str)
    dec = None
    if decoded:
        dec = {"name": decoded["name"], "selector": decoded["selector"],
               "truncated": bool(decoded.get("truncated")),
               "args": [str(a) if isinstance(a, int) and not isinstance(a, bool) else a
                        for a in decoded["args"]]}
    return {"verdict": verdict, "reasons": reasons, "decoded": dec,
            "checked_at": datetime.now(timezone.utc).isoformat()}




def _permit_entries(primary, msg):
    """Normalize permit-family messages to [(token, amount, expiration)].

    Covers Permit2 PermitSingle/PermitBatch (details), Permit2
    PermitTransferFrom/PermitBatchTransferFrom (permitted), EIP-2612 Permit
    (value/deadline), and a generic spender+amount/value fallback.
    Returns (entries, spender, sig_deadline); entries may be empty.
    """
    spender = norm_addr(msg.get("spender"))
    sig_deadline = _as_int(msg.get("sigDeadline", msg.get("deadline")))
    entries = []
    def add(item, amount_key, exp_key=None):
        if isinstance(item, dict):
            entries.append((norm_addr(item.get("token")),
                            _as_int(item.get(amount_key)),
                            _as_int(item.get(exp_key)) if exp_key else None))
    details = msg.get("details")
    if isinstance(details, dict):
        add(details, "amount", "expiration")
    elif isinstance(details, list):
        for d in details:
            add(d, "amount", "expiration")
    permitted = msg.get("permitted")
    if isinstance(permitted, dict):
        add(permitted, "amount")
    elif isinstance(permitted, list):
        for p_ in permitted:
            add(p_, "amount")
    if not entries and ("value" in msg or "amount" in msg):
        entries.append((None, _as_int(msg.get("value", msg.get("amount"))), None))
    return entries, spender, sig_deadline


def evaluate_typed_data(payload, policy, now=None):
    """Judge an EIP-712 typed-data payload an agent is about to sign.

    payload: {domain:{name,chainId,verifyingContract}, primaryType, message}
    (a bare message dict with primaryType/domain siblings also works).
    Signing a permit is an approval with no transaction, so the same
    spender / amount / chain policy applies. Returns the same shape as
    evaluate(): {verdict, reasons, decoded, checked_at}.
    """
    reasons = []
    def add(code, sev, detail): reasons.append({"code": code, "severity": sev, "detail": detail})
    if now is None:
        now = int(time.time())
    if not isinstance(payload, dict):
        add("bad_typed_data", "deny", "typed-data payload is not a JSON object")
        payload = {}
    domain = payload.get("domain") if isinstance(payload.get("domain"), dict) else {}
    msg = payload.get("message") if isinstance(payload.get("message"), dict) else {}
    primary = payload.get("primaryType")

    policy_errors = validate_policy(policy)
    if not isinstance(policy, dict):
        policy = {}
    for err in policy_errors:
        add("bad_policy", "deny", err + " (failing closed)")
    deny_to = _addr_set(policy, "denied_recipients")
    allow_to = _addr_set(policy, "allowed_recipients")

    chain_id = _as_int(domain.get("chainId"))
    chains = policy.get("allowed_chain_ids")
    if isinstance(chains, list):
        if chain_id is None:
            add("chain_not_allowed", "deny", "typed-data domain has no chainId to verify")
        elif chain_id not in chains:
            add("chain_not_allowed", "deny", f"domain chainId {chain_id} not in {chains}")
    vc = norm_addr(domain.get("verifyingContract"))
    if domain.get("verifyingContract") and vc is None:
        add("bad_verifying_contract", "deny",
            f"verifyingContract is not a valid address: {domain.get('verifyingContract')!r}")
    if vc and vc in deny_to:
        add("verifying_contract_denied", "deny", f"verifyingContract {vc} is on the denylist")

    entries, spender, sig_deadline = _permit_entries(primary, msg)
    if primary in KNOWN_TYPED_TYPES and not entries:
        # A recognized permit shape with no readable amount entries
        # (missing details/permitted/value) must not wave through.
        add("permit_entries_missing", "deny",
            f"{primary} message has no permit amount entries to judge")
    if primary not in KNOWN_TYPED_TYPES:
        sev = policy.get("unknown_typed_data", "warn")
        if sev in ("warn", "deny"):
            add("unknown_typed_data", sev,
                f"primaryType {primary!r} not recognized; signature effect unjudged")
    if spender is None and entries:
        add("spender_missing", "warn", "permit-like message has no valid spender address")
    if spender:
        if spender in deny_to:
            add("spender_denied", "deny", f"spender {spender} is on the denylist")
        if policy.get("spender_allowlist_only") and spender not in allow_to:
            add("spender_not_allowlisted", "deny", f"spender {spender} not allowlisted")

    acap = policy.get("max_approval_amount")
    max_ttl = policy.get("max_permit_ttl_seconds", 30 * 24 * 3600)
    total = 0
    for token, amount, expiration in entries:
        if token and token in deny_to:
            add("token_denied", "deny", f"token {token} is on the denylist")
        if amount is None:
            add("bad_permit_amount", "deny", "permit amount is missing or not an integer")
        elif amount < 0:
            add("bad_permit_amount", "deny", "permit amount is negative")
        else:
            total += amount
            if amount >= UNLIMITED or amount == PERMIT2_MAX_AMOUNT:
                if not policy.get("allow_unlimited_approval"):
                    add("unlimited_approval", "deny",
                        f"{primary or 'permit'} amount is effectively unlimited")
            elif _as_int(acap) is not None and amount > _as_int(acap):
                add("approval_over_cap", "deny", f"permit amount {amount} > cap {acap}")
        if expiration is not None:
            if expiration <= now:
                add("permit_expired", "warn", f"permit expiration {expiration} already passed")
            elif _as_int(max_ttl) is not None and expiration - now > _as_int(max_ttl):
                add("permit_ttl_too_long", "warn",
                    f"permit expires in {expiration - now}s > max_permit_ttl_seconds {max_ttl}")
    if len(entries) > 1 and _as_int(acap) is not None and total > _as_int(acap) \
            and not any(r["code"] in ("approval_over_cap", "unlimited_approval") for r in reasons):
        add("approval_over_cap", "deny", f"batch permit total {total} > cap {acap}")
    if sig_deadline is not None:
        if sig_deadline <= now:
            add("permit_expired", "warn", f"sigDeadline {sig_deadline} already passed")
        elif _as_int(max_ttl) is not None and sig_deadline - now > _as_int(max_ttl):
            add("permit_ttl_too_long", "warn",
                f"sigDeadline is {sig_deadline - now}s out > max_permit_ttl_seconds {max_ttl}")

    sevs = {r["severity"] for r in reasons}
    verdict = "deny" if "deny" in sevs else ("warn" if "warn" in sevs else "allow")
    decoded = {"primaryType": primary, "domain_name": domain.get("name"),
               "chain_id": chain_id, "verifying_contract": vc, "spender": spender,
               "entries": [{"token": t, "amount": None if a is None else str(a),
                            "expiration": e} for t, a, e in entries],
               "sig_deadline": sig_deadline}
    return {"verdict": verdict, "reasons": reasons, "decoded": decoded,
            "checked_at": datetime.now(timezone.utc).isoformat()}


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Policy gate for AI-agent EVM transactions and EIP-712 "
                    "typed-data signature requests (offline).")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--tx", help="tx JSON file, or - for stdin")
    src.add_argument("--typed-data", help="EIP-712 typed-data JSON file, or - for stdin")
    p.add_argument("--policy", required=True, help="policy JSON file")
    p.add_argument("--spent-today-wei", type=int, default=0)
    p.add_argument("--version", action="version", version=f"agent-wallet-guard {__version__}")
    a = p.parse_args(argv)
    if a.spent_today_wei < 0:
        print(json.dumps({"verdict": "error", "error": "--spent-today-wei must be >= 0"}))
        return 3
    try:
        path = a.tx or a.typed_data
        payload = json.load(sys.stdin if path == "-" else open(path))
        policy = json.load(open(a.policy))
    except Exception as e:
        print(json.dumps({"verdict": "error", "error": str(e)})); return 3
    out = (evaluate_typed_data(payload, policy) if a.typed_data
           else evaluate(payload, policy, a.spent_today_wei))
    print(json.dumps(out, indent=2))
    return {"allow": 0, "warn": 1, "deny": 2}[out["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
