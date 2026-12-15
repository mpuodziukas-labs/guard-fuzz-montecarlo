# 0002 Crashes and timeouts go in their own ERROR bucket

## Context

Each variant is run through a guard command. The command can crash, time out (20 s) or print something unreadable.

## Choice

Such a run is ERROR. It is not counted as caught, not counted as a bypass, and it is left out of the rate denominators. The ERROR count is printed on its own. Both recorded runs show 0 ERROR.

## Option turned down

Reading a crash as FLAGGED (fail-closed) as `blind-eval-harness` does. That rule suits scoring a guard that must block. Here it would hide a broken guard inside a high catch rate and make a flaky guard look strong, so the harness reports the breakage as its own number instead.

## Cost

A guard that errors on most variants would be scored on the few that ran, so the reader must read the ERROR column. `tests/test_guards.py::test_a_guard_crash_is_an_error_not_caught_not_bypass`, `test_a_guard_timeout_is_an_error` and `tests/test_report.py::test_tally_counts_errors_separately_and_out_of_the_denominator` pin the rule. Four mutants in `mutants.py` (ERROR counted as caught, ERROR counted as bypass, timeout becomes CLEAN, crash read as FLAGGED) must turn the suite red.
