import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from agent_wallet_guard import evaluate, evaluate_typed_data, decode_calldata

ALICE = "0x" + "11" * 20
BOB = "0x" + "22" * 20
EVIL = "0x" + "ee" * 20
TOKEN = "0x" + "aa" * 20

def word_addr(a): return "0" * 24 + a[2:]
def word_uint(n): return format(n, "064x")
def approve(spender, amount): return "0x095ea7b3" + word_addr(spender) + word_uint(amount)
def transfer(to, amount): return "0xa9059cbb" + word_addr(to) + word_uint(amount)
def set_all(op, flag): return "0xa22cb465" + word_addr(op) + word_uint(1 if flag else 0)

POLICY = {
    "allowed_chain_ids": [1, 8453],
    "max_value_wei_per_tx": 10**17,
    "max_value_wei_per_day": 3 * 10**17,
    "denied_recipients": [EVIL],
    "max_approval_amount": 10**9,
    "max_token_amount_per_tx": 10**9,
}

def tx(**kw):
    base = {"to": TOKEN, "value_wei": 0, "data": "0x", "chain_id": 1}
    base.update(kw); return base

class TestGuard(unittest.TestCase):
    def v(self, t, p=POLICY, spent=0): return evaluate(t, p, spent)["verdict"]
    def codes(self, t, p=POLICY, spent=0): return {r["code"] for r in evaluate(t, p, spent)["reasons"]}

    def test_plain_small_transfer_allowed(self):
        self.assertEqual(self.v(tx(to=ALICE, value_wei=10**16)), "allow")
    def test_value_over_cap_denied(self):
        self.assertIn("value_over_per_tx_cap", self.codes(tx(to=ALICE, value_wei=10**18)))
    def test_daily_cap(self):
        self.assertIn("value_over_daily_cap", self.codes(tx(to=ALICE, value_wei=10**17), spent=25 * 10**16))
    def test_wrong_chain(self):
        self.assertIn("chain_not_allowed", self.codes(tx(chain_id=56)))
    def test_denied_recipient(self):
        self.assertIn("recipient_denied", self.codes(tx(to=EVIL, value_wei=1)))
    def test_contract_creation_denied(self):
        self.assertIn("contract_creation", self.codes(tx(to=None, data="0x6000")))
    def test_unlimited_approval_denied(self):
        self.assertIn("unlimited_approval", self.codes(tx(data=approve(BOB, 2**256 - 1))))
    def test_approval_over_cap(self):
        self.assertIn("approval_over_cap", self.codes(tx(data=approve(BOB, 10**10))))
    def test_small_approval_allowed(self):
        self.assertEqual(self.v(tx(data=approve(BOB, 10**6))), "allow")
    def test_approve_evil_spender(self):
        self.assertIn("spender_denied", self.codes(tx(data=approve(EVIL, 1))))
    def test_set_approval_for_all_denied(self):
        self.assertIn("set_approval_for_all", self.codes(tx(data=set_all(BOB, True))))
    def test_set_approval_for_all_revoke_allowed(self):
        self.assertEqual(self.v(tx(data=set_all(BOB, False))), "allow")
    def test_token_transfer_to_evil(self):
        self.assertIn("recipient_denied", self.codes(tx(data=transfer(EVIL, 5))))
    def test_token_amount_over_cap(self):
        self.assertIn("token_amount_over_cap", self.codes(tx(data=transfer(ALICE, 10**12))))
    def test_unknown_selector_warns(self):
        self.assertEqual(self.v(tx(data="0xdeadbeef" + "00" * 32)), "warn")
    def test_unknown_selector_deny_policy(self):
        p = dict(POLICY, unknown_selector="deny")
        self.assertEqual(self.v(tx(data="0xdeadbeef" + "00" * 32), p), "deny")
    def test_multicall_warns(self):
        self.assertIn("opaque_batch", self.codes(tx(data="0xac9650d8" + "00" * 64)))
    def test_malformed_calldata(self):
        self.assertIn("malformed_calldata", self.codes(tx(data="0xzz")))
    def test_bad_address(self):
        self.assertIn("bad_to_address", self.codes(tx(to="not-an-address")))
    def test_allowlist_only(self):
        p = dict(POLICY, recipient_allowlist_only=True, allowed_recipients=[ALICE])
        self.assertIn("recipient_not_allowlisted", self.codes(tx(to=BOB, value_wei=1), p))
        self.assertEqual(self.v(tx(to=ALICE, value_wei=1), p), "allow")
    def test_function_allowlist(self):
        p = dict(POLICY, allowed_functions=["transfer"])
        self.assertIn("function_not_allowed", self.codes(tx(data=approve(BOB, 1)), p))
    def test_decode_transfer(self):
        d = decode_calldata(transfer(ALICE, 123))
        self.assertEqual(d["name"], "transfer"); self.assertEqual(d["args"], [ALICE, 123])
    def test_permit_unlimited(self):
        data = "0xd505accf" + word_addr(ALICE) + word_addr(BOB) + word_uint(2**256 - 1) + word_uint(9999999999)
        self.assertIn("unlimited_approval", self.codes(tx(data=data)))

NOW = 1_800_000_000
PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"

def permit_single(amount=10**6, spender=BOB, chain=1, expiration=NOW + 3600,
                  sig_deadline=NOW + 3600, token=TOKEN):
    return {"domain": {"name": "Permit2", "chainId": chain,
                       "verifyingContract": PERMIT2},
            "primaryType": "PermitSingle",
            "message": {"details": {"token": token, "amount": amount,
                                    "expiration": expiration, "nonce": 0},
                        "spender": spender, "sigDeadline": sig_deadline}}

class TestTypedData(unittest.TestCase):
    def v(self, p, policy=POLICY): return evaluate_typed_data(p, policy, now=NOW)["verdict"]
    def codes(self, p, policy=POLICY):
        return {r["code"] for r in evaluate_typed_data(p, policy, now=NOW)["reasons"]}

    def test_small_permit2_allowed(self):
        self.assertEqual(self.v(permit_single()), "allow")
    def test_permit2_unlimited_uint160_denied(self):
        self.assertIn("unlimited_approval", self.codes(permit_single(amount=2**160 - 1)))
    def test_permit2_over_cap_denied(self):
        self.assertIn("approval_over_cap", self.codes(permit_single(amount=10**10)))
    def test_permit2_evil_spender_denied(self):
        self.assertIn("spender_denied", self.codes(permit_single(spender=EVIL)))
    def test_permit2_wrong_chain_denied(self):
        self.assertIn("chain_not_allowed", self.codes(permit_single(chain=56)))
    def test_permit2_missing_chain_denied(self):
        p = permit_single(); del p["domain"]["chainId"]
        self.assertIn("chain_not_allowed", self.codes(p))
    def test_permit2_long_ttl_warns(self):
        self.assertIn("permit_ttl_too_long",
                      self.codes(permit_single(expiration=NOW + 365 * 24 * 3600)))
        self.assertEqual(self.v(permit_single(sig_deadline=NOW + 365 * 24 * 3600)), "warn")
    def test_permit2_expired_warns(self):
        self.assertIn("permit_expired", self.codes(permit_single(expiration=NOW - 1)))
    def test_permit_batch_total_over_cap(self):
        p = {"domain": {"name": "Permit2", "chainId": 1, "verifyingContract": PERMIT2},
             "primaryType": "PermitBatch",
             "message": {"details": [
                 {"token": TOKEN, "amount": 6 * 10**8, "expiration": NOW + 60, "nonce": 0},
                 {"token": BOB, "amount": 6 * 10**8, "expiration": NOW + 60, "nonce": 0}],
                 "spender": BOB, "sigDeadline": NOW + 60}}
        self.assertIn("approval_over_cap", self.codes(p))
    def test_eip2612_permit_unlimited(self):
        p = {"domain": {"name": "Token", "chainId": 1, "verifyingContract": TOKEN},
             "primaryType": "Permit",
             "message": {"owner": ALICE, "spender": BOB, "value": str(2**256 - 1),
                         "nonce": 0, "deadline": NOW + 3600}}
        self.assertIn("unlimited_approval", self.codes(p))
    def test_permit_transfer_from_over_cap(self):
        p = {"domain": {"name": "Permit2", "chainId": 8453, "verifyingContract": PERMIT2},
             "primaryType": "PermitTransferFrom",
             "message": {"permitted": {"token": TOKEN, "amount": 10**12},
                         "spender": BOB, "nonce": 1, "deadline": NOW + 600}}
        self.assertIn("approval_over_cap", self.codes(p))
    def test_unknown_typed_data_warns_and_deny_policy(self):
        p = {"domain": {"name": "Seaport", "chainId": 1, "verifyingContract": TOKEN},
             "primaryType": "OrderComponents", "message": {"offerer": ALICE}}
        self.assertEqual(self.v(p), "warn")
        self.assertEqual(self.v(p, dict(POLICY, unknown_typed_data="deny")), "deny")
    def test_spender_allowlist_only(self):
        pol = dict(POLICY, spender_allowlist_only=True, allowed_recipients=[ALICE])
        self.assertIn("spender_not_allowlisted", self.codes(permit_single(), pol))
        self.assertEqual(self.v(permit_single(spender=ALICE), pol), "allow")
    def test_bad_amount_denied(self):
        self.assertIn("bad_permit_amount", self.codes(permit_single(amount="lots")))

if __name__ == "__main__":
    unittest.main()
