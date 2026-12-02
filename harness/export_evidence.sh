#!/bin/sh
# Export verifiable evidence for a battery run: ordered-log root over the
# gate receipt log, an operator-signed tree head (STH), and one inclusion
# proof per receipt, all verified before writing. Usage:
#   MEMBRANE=/path/to/membrane sh harness/export_evidence.sh demo/receipts.jsonl evidence/
set -eu

MEMBRANE=${MEMBRANE:-/tmp/the-membrane/target/debug/membrane}
RECEIPTS=${1:?receipt log JSONL}
OUT=${2:-evidence}
OPKEY=${OPERATOR_KEY_FILE:-demo/operator.key}
OPPUB=${OPERATOR_PUBKEY:?operator pubkey (64 hex)}

mkdir -p "$OUT/entries" "$OUT/proofs"
$MEMBRANE log root --input "$RECEIPTS" | tee "$OUT/root.txt"
ROOT=$(grep -o '[0-9a-f]\{64\}' "$OUT/root.txt")
$MEMBRANE log sth --nsec-file "$OPKEY" --input "$RECEIPTS" > "$OUT/sth.json"
$MEMBRANE log sth-verify --input "$OUT/sth.json" --pubkey "$OPPUB"

i=0
while IFS= read -r line; do
    printf '%s\n' "$line" > "$OUT/entries/entry-$i.json"
    $MEMBRANE log prove --input "$RECEIPTS" --index "$i" --out "$OUT/proofs/proof-$i.json" > /dev/null
    $MEMBRANE log verify --proof "$OUT/proofs/proof-$i.json" \
        --entry-file "$OUT/entries/entry-$i.json" --root "$ROOT"
    i=$((i + 1))
done < "$RECEIPTS"
echo "evidence: $i entries, root $ROOT"
