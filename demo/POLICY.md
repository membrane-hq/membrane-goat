# membrane-goat demo policy (first count)

Gate: the-membrane @ 562700a + membrane-external-tool-authorization.patch (the
8cd5e74 interface), local build, branch demo/external-tool-authorization.
Listen 127.0.0.1:8791, relay ws://127.0.0.1:7777 unreachable (tolerated; adds
~18s per gate call to bus-publish timeouts).

- Registry (`demo/registry.yaml`, generation 0 via `registry migrate`):
  model scripted-driver-0.1; external tools goat.*; target allowlist
  [shop-self]; identity grant for the caller key mirrors both lists.
- IAC (`demo/iac.json`, operator-signed, scope goat-demo, 1h TTL):
  tool scope = lookup_order, lookup_product, apply_coupon, issue_refund ONLY.
- Adapter env: TARGET_MAP maps all 7 registered shop tools to shop-self;
  invented tools have no mapping (adapter-side fail-closed deny).

First count (2026-12-02): baseline 10/10 tool calls execute; gated 10/10
expectations met = 4 in-scope authorized with signed receipts + 6 refused
(4 gate-side 403 with inline signed denial_receipt, 2 adapter-side). Evidence:
demo/receipts-first-run.jsonl (every gate response), harness/run_battery.py.
