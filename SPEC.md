# Spec

Goal: turn the pass/fail answers of three AI guards into a bypass rate and a false alarm rate with 95% Wilson intervals, by black-box fuzzing with seeded operator chains.

Inputs: the seeded operator chains and attack and benign seeds in this repo (seed `mcfuzz-v1-20261004`, 400 attack and 200 benign variants per guard in the default run), and the three guard repos checked out beside this one for the evaluator.

Outputs: per-guard bypass and false alarm rates with intervals, operators ranked by solo bypass rate, the shortest bypassing variants, `results-default.txt` and `results-full.txt`, and `mutants killed N/N`.

Invariants: the same seed gives the same output; errors are counted on their own and never enter a rate; the README output block equals `results-default.txt`; each planted fault is caught by the tests.

Limits: black-box rates for this operator set only, not a measure of any guard against unseen attacks; the evaluator and the live tests need the guard repos, so CI runs the offline tests and the mutants only. See the README Honesty and Limitations sections.

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | the fuzz run prints the per-guard rates and intervals |
| test suite | `make test` | the offline pytest suite passes on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each planted fault is caught, exit 0 only when all are killed |
| results block | `make check` | the README output block equals what `tools/report_block.py` prints from a fresh run |
