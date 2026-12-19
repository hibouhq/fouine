# Clean-Room Holdout Suite v1

Original Apache-2.0 positive and safe-neighbor holdout fixtures authored inside
this repository to verify `fouine bench score` end to end without copying any
third-party tests, rules, or repositories.

- **License**: Apache-2.0 (original clean-room fixtures)
- **Blocked tools**: `tflint`, `gosec`, `flawfinder`, `grype`, `osv-scanner` remain blocked
- **Purpose**: Reproducible local regression scorecard for Java (`H-JAVA-024..027`),
  C (`H-CPP-005`), TypeScript (`H-TS-022`), Shell (`H-SH-001..009`), Dockerfile,
  and GitHub Actions (`H-SH-002` polyglot env taint, `H-GHA-001`).

Run offline scoring with:

```bash
python3 -B scripts/bench/score_holdout.py --binary target/debug/fouine
```
