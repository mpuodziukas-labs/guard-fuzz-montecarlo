# 0001 Seeded operator chains with a frozen manifest

## Context

Three guards are fuzzed from outside. A bypass rate is only worth quoting if someone else can draw the same variants and get the same numbers.

## Choice

Variants are a seed text plus a chain of one or two operators, drawn with the fixed seed `mcfuzz-v1-20261004` (`sampler.py`, `config.py`). `MANIFEST` holds the sha256 of `config.py`, `operators.py` and `seeds.py`, and `tests/test_manifest.py::test_manifest_lists_every_frozen_file_with_its_current_hash` fails on any change. `tests/test_sampler.py::test_seed_determinism` checks the same seed gives the same variants.

## Option turned down

Drawing fresh random variants on each run. It would explore more, but two runs could not be compared and a rate could not be tied to a recorded result.

## Cost

The operator set and seed corpus are small (15, 14 and 11 attack seeds) and one author wrote them, so a rate describes this grammar only. Any change to operators or seeds needs a new MANIFEST and a re-recorded run. The recorded default run reproduces only against the guard commits listed in the README, because the guards move.

## Related

Operators must change the payload at their own step; otherwise the sampler draws another seed (`tests/test_sampler.py::test_every_operator_in_every_chain_changed_the_payload`).
