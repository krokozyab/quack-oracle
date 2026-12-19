# oracle_scanner 0.9.1

Built for DuckDB v2.0.1. Install with `INSTALL oracle_scanner FROM community;`
once the release is published. A correctness release: it fixes the findings of a
full review of [0.9.0](RELEASE_NOTES_0.9.0.md) and adds no features. Read
**Behaviour changes** before upgrading.

## Behaviour changes

- **A `MERGE` that could drop its update is refused.** When the `ON` condition
  reaches a key column on only some branches (`ON (pk = ... OR uk = ...)`), the
  update of that key was skipped for all rows. It now runs only when every
  branch contains the key; otherwise the statement is refused.
- **Attached `INSERT` and `UPDATE` are refused with the optimizer disabled.**
  An explicit `DEFAULT` then reached Oracle as `NULL`.
- **`CREATE TABLE` with a generated column is refused** instead of creating the
  table without that column.
- **A fractional `NUMBER` read into a `BIGINT` mapping is an error** instead of
  being truncated.

## Writes and transactions

- **`DELETE ... USING` deletes the right rows.** It addressed rows by the last
  column of the joined chunk, which can be joined text or another row's ROWID;
  it now uses the bound ROWID, as DuckDB's own `DELETE` does.
- **A prepared `oracle_execute` / `oracle_execute_many` no longer commits
  inside a later transaction:** the auto-commit check runs at execution, not only
  at `PREPARE`.
- **Callables commit only after the reply has the declared shape**, so a call
  whose result is refused leaves nothing committed.
- **Date text past 2262 can be written** to a `DATE` or `TIMESTAMP`.

## Catalog and snapshots

- **An object without visible columns no longer breaks the attached database.**
  One such view or table made every lookup fail; it is now left out.
- **`oracle_snapshot` reads at the SCN it records**, also when the catalog is
  named in a different case, and builds the snapshot in one transaction.
- **A prepared `oracle_scan_parallel` takes a new SCN on each `EXECUTE`.**

## Values

- `TIMESTAMP_NS` infinity is refused in filters and writes instead of wrapping.
- `TIMESTAMP WITH LOCAL TIME ZONE` values before 1582 shift in Oracle's calendar.
- BC years print with their sign first; time-zone offsets with invalid minutes or
  signs are refused.
- JSON numbers no longer depend on the process locale's decimal point.
- A `VECTOR` of zero dimensions is refused, read or written.

## Cancellation and sessions

- **Ctrl-C in the middle of a long result ends in milliseconds.** Oracle answers a
  cancel during a streaming fetch with a reset and then a new error message
  (captured on 19c and Free 23ai). The partial response was joined to it and the
  fetch waited for the read timeout; it now ends with ORA-01013 and the session
  stays usable.
- A session with an unanswered cancel, or whose background fetch was cancelled,
  is not returned to the pool; a transaction's shared session is closed by its
  last owner.
- Opening an attached scan can be interrupted, and read sessions take the
  caller's I/O deadline.

## Protocol hardening

- A wide row continuation that both count encodings could read is refused
  instead of guessed.
- The negotiated SDU is read from its 32-bit field on newer servers.
- A server report ahead of an execute's describe is skipped.
- A `tnsnames.ora` with an unclosed entry no longer loops forever.

## Verification

- **Offline suites:** the protocol and adapter suites, both clean under
  ThreadSanitizer; clang-tidy clean.
- **Build matrix:** linux_amd64, linux_arm64, osx_arm64 and windows_amd64 against
  DuckDB v2.0.1.
- **Live protocol stages:** all 19 against Oracle 19c and Free 23ai over TCP,
  including the new mid-response cancel stage.
- **Not verified in this release:** TCPS against an Autonomous Database.
