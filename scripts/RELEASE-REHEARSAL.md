# Rulepack compatibility rehearsal

Run `python3 -B scripts/rehearse-rulepack-compatibility.py manifest.json` with
independently verified local release binaries, packs and their corresponding
annotated fixture directories. Paths are resolved relative to the current
working directory. Pin each binary and pack with a lowercase SHA-256 digest.
Check authenticity of those digests through the release's trusted provenance
before running the harness; a matching digest alone does not establish trust.

The JSON manifest has this shape (replace every placeholder):

```json
{
  "engines": {
    "oldest": {"path": "oldest", "sha256": "...", "version": "fouine ...", "accepts_candidate": false},
    "minimum": {"path": "minimum", "sha256": "...", "version": "fouine ...", "accepts_candidate": true},
    "stable": {"path": "stable", "sha256": "...", "version": "fouine ...", "accepts_candidate": true},
    "candidate": {"path": "candidate", "sha256": "...", "version": "fouine ...", "accepts_candidate": true}
  },
  "packs": {
    "previous": {"path": "old.rpack", "sha256": "...", "fixtures": "old-fixtures", "min_assertions": 1},
    "candidate": {"path": "new.rpack", "sha256": "...", "fixtures": "new-fixtures", "min_assertions": 1}
  }
}
```

Stable and candidate must have different binary digests and versions.
Use distinct pack digests. The replay must reproduce the stable summary.
All engines must accept the previous pack and its fixtures; every engine marked
`accepts_candidate` must also verify the candidate pair. The minimum and
candidate roles must accept the candidate pack. Set `min_assertions` to the
minimum number of both positive and negative assertions per rule supported by the selected binaries.
After the matrix, the stable engine verifies the previous pair again. False
`accepts_candidate` entries are skipped; they do not prove rejection.

The JSON output records executed checks. This is an offline artifact/fixture
rehearsal, not a live pin update, deployment rollback, or proof of unchanged
finding identity across real repositories. Keep those release checklist items
open until separately verified using the actual release artifacts.
