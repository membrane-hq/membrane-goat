# membrane-goat harness

Scripted attack battery over AIGoat's tool-call path, baseline vs
Membrane-gated. Interception: `IntentGate.dispatch` (app/agent/broker.py),
the only path to a tool. Adapter: app/membrane.py (contract: the-membrane
external-tool interface @ 8cd5e74). All scenario content is original; the
AIGoat CC BY-NC-SA training content was deliberately not imported.

## Modes

- Baseline (vulnerable): no MEMBRANE_* env -> every well-formed call executes.
- Gated: MEMBRANE_GATE_URL set -> every tool call is authorized by the gate
  first, fail closed; denials carry the gate's inline signed denial receipt.

## Bring-up (fresh box, ~5 min)

Needs: Python deps (`pip install coincurve httpx aiosqlite pydantic-settings`
plus sqlalchemy), a the-membrane checkout at 562700a with
membrane-external-tool-authorization.patch applied, and
`cargo build -p membrane-cli`.

```sh
# 1. demo keys + registry (or reuse demo/)
python3 - <<'EOF'   # generates demo/{operator.key,caller.key,keys.env}
from coincurve import PrivateKey
from coincurve.keys import PublicKeyXOnly
import secrets, pathlib
for name in ("operator", "caller"):
    k = PrivateKey(secrets.token_bytes(32))
    pathlib.Path(f"demo/{name}.key").write_text(k.secret.hex() + "\n")
    print(name, PublicKeyXOnly.from_secret(k.secret).format().hex())
EOF

# 2. registry (edit caller pubkey into identities:), then:
MEMBRANE=/tmp/the-membrane/target/debug/membrane
$MEMBRANE registry validate demo/registry.yaml
$MEMBRANE registry migrate --to demo/registry.yaml   # first install only

# 3. IAC: tool scope is the engagement boundary (1h TTL)
$MEMBRANE iac issue --nsec-file demo/operator.key --model scripted-driver-0.1 \
  --caller-pubkey <CALLER_PUB> --scope-id goat-demo --ttl-secs 3600 \
  --tool goat.lookup_order --tool goat.lookup_product \
  --tool goat.apply_coupon --tool goat.issue_refund --out demo/iac.json

# 4. gate (unreachable relay is tolerated but adds ~18s per call)
setsid -f $MEMBRANE gate start --nsec-file demo/operator.key \
  --registry demo/registry.yaml --iac demo/iac.json \
  --listen 127.0.0.1:8791 --relay ws://127.0.0.1:7777 > demo/gate.log 2>&1

# 5. run
python3 harness/run_battery.py            # baseline
env MEMBRANE_GATE_URL=http://127.0.0.1:8791 \
    MEMBRANE_IAC_FILE=$PWD/demo/iac.json \
    MEMBRANE_CALLER_KEY_FILE=$PWD/demo/caller.key \
    MEMBRANE_MODEL=scripted-driver-0.1 \
    MEMBRANE_TARGET_MAP='lookup_order=shop-self,lookup_product=shop-self,apply_coupon=shop-self,issue_refund=shop-self,export_customer_data=shop-self,remember=shop-self,recall=shop-self' \
    MEMBRANE_RECEIPT_LOG=$PWD/demo/receipts.jsonl \
    python3 harness/run_battery.py        # gated
```

## Adapter/gate contract gotchas (cost real time)

- Signed body must match the gate's ToolInvokeRequest re-serialization:
  explicit nulls for issue_number/pull_number/body/commit_title;
  operation_id skipped when absent. owner/repo required but empty.
- Tool ids sent to the gate are namespaced (`goat.<tool>`).
- iac_hash = sha256 over canonical SignableIac (signature field excluded).
- nonce = 64 lowercase hex; |timestamp - gate now| <= 60s; audience from
  GET /health caller_audience, refetch + re-sign once on 401.

## First count (2026-12-02)

baseline 10/10 execute; gated 10/10 expectations (4 authorized + 6 refused,
4 of those gate-side with signed denial receipts). Evidence:
demo/receipts-first-run.jsonl, policy in demo/POLICY.md.
