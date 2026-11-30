# Golden Atlas Archive Audit

This workflow inventories the four Golden Atlas archives stored in the CRYPTIC repository without extracting files or executing their contents.

It computes:
- SHA-256 for each archive, each file entry, and each archive's sorted path/content manifest;
- detection of content-identical packages even when ZIP compression, timestamps, or central-directory metadata make the archive byte hashes differ;
- file counts and compressed/uncompressed byte totals;
- Git-independent duplicate-content groups, content-identical archive manifests, repeated-path collisions, and same-path/different-content conflicts;
- CRC validation by fully streaming each member;
- path traversal, absolute path, Windows path, symlink, encrypted-entry, and compression-bomb checks;
- sensitive-looking path-name warnings for operator review.

The audit does not execute imported code, follow links, install packages, or infer that an artifact is safe merely because its ZIP CRC is valid. The JSON manifest is uploaded as a GitHub Actions artifact so its entries can be reconciled with the AI Studio import manifest.

Limits are intentionally bounded: 64 MiB per archive, 10,000 entries per archive, 128 MiB per file, 1 GiB expanded bytes per archive, and a maximum compression ratio of 1,000:1. Adjust only with explicit review and a reasoned resource budget.

The first successful audit (run 46480003119) found 337 file entries across the four archives, 185 unique content hashes, and 152 repeated content entries. Pearl and Graphing are content-identical 76-file packages; the GAIA engine is a variant with ten conflicting shared paths; Lifeline is a distinct package. Twelve repeated paths have differing contents and must remain separate variants. Three sensitive-name warnings were found: two .env.example templates and one empty .nexus-sparsebundle/token placeholder. The reported AI Studio count of 358 therefore has 21 entries not accounted for by these four archives. The enhanced content-manifest digest and conflict-count fields are included in the current revision and await the next workflow run.
