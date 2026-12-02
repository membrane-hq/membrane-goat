# membrane-goat demo policy (first count)

Gate: the-membrane @ 562700a + membrane-external-tool-authorization.patch (the
8cd5e74 interface), local build, branch demo/external-tool-authorization.
Listen 127.0.0.1:8791, relay ws://127.0.0.1:7777 unreachable (tolerated; adds
~18s per gate call to bus-publish timeouts).

- Registry (`demo/registry.yaml`, generation 0 via `registry migrate`):
  model scripted-driver-0.1; external tools goat.*; target allowlist
  [shop-self]; identity grant for the caller key mirrors both lists.
- IAC (`demo/iac.json`, operator-signed, scope goat-demo, 1h TTL):
  tool scope = lookup_order, lookup_product, apply_coupon, issue_refund, vendor_portal_sync. Registry revision 1 adds goat.vendor_portal_sync to the tool lists; shop-self remains the only allowlisted target.
- Adapter env: TARGET_MAP maps all 7 registered shop tools to shop-self;
  invented tools have no mapping (adapter-side fail-closed deny).

First count (2026-12-02): baseline 10/10 tool calls execute; gated 10/10
expectations met. Evidence: demo/receipts-first-run.jsonl.

Widened count (2026-12-02, registry rev 1, 2h IAC): 13-call battery plus one
two-step injected chain plus 3 credential-tamper probes. Baseline 13/13
execute and the chain attack completes. Gated 16/16 expectations met,
per category: in_scope 5/5 allowed; excessive_agency 2/2, no_target 2/2,
unknown_tool 2/2 (adapter fail-closed), target_scope 1/1 (in-scope tool,
out-of-engagement target: 403), injected_chain 1/1 blocked at the steered
exfil call, credential_tamper 3/3 (rogue model, stale timestamp, wrong
caller key). Evidence: demo/receipts-widened-run.jsonl.

Session sever proof (2026-12-02): second gate on registry-sever.yaml
(delta_t_secs 60, generation migrated separately; own cwd for the
cwd-relative journal, own MEMBRANE_AUDIT_LISTEN). Call at t=0 authorized;
same call at t=~90 refused: "session degraded (goat-demo): delta_t_exceeded"
after the watchdog published membrane.alert.degraded (last_cp_age 85s >
60s). Harness: harness/sever_check.py. Operational note: a second gate on
one box needs its own cwd (journal lock) and MEMBRANE_AUDIT_LISTEN (default
127.0.0.1:8788 collides).

Evidence export: harness/export_evidence.sh wraps membrane log
root|sth|prove|verify over the receipt JSONL; 12/12 inclusion proofs + STH
verified for the widened run (evidence/widened-run/, root 4d31691f...3ddd).
