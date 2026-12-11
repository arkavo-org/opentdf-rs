#!/usr/bin/env bash
# Print the axioms each theorem in Pdp/Axioms.lean depends on, and fail unless
# every one depends only on propext, Classical.choice and Quot.sound.
# (Pdp/Axioms.lean also fails the build itself; this is the readable record.)
# Run from proofs/pdp after `lake build`.
set -euo pipefail

out=$(lake env lean Pdp/Axioms.lean)
printf '%s\n' "$out"

expected=$(grep -c '^#print axioms ' Pdp/Axioms.lean)
reported=$(printf '%s\n' "$out" | grep -cE "depends on axioms|does not depend on any axioms" || true)
if [ "$expected" -ne "$reported" ]; then
  echo "error: expected $expected axiom reports, got $reported" >&2
  exit 1
fi

std='(propext|Classical\.choice|Quot\.sound)'
if printf '%s\n' "$out" | grep "depends on axioms" \
    | grep -vE "depends on axioms: \[$std(, $std)*\]$"; then
  echo "error: the theorems above depend on non-standard axioms" >&2
  exit 1
fi
echo "ok: $expected theorems depend only on propext, Classical.choice and Quot.sound"
