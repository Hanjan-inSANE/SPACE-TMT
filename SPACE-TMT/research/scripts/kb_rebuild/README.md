# Reproducing the SPACE TMT release

For a changed KB, use the [update procedure](UPDATES.md). The command below verifies the frozen release.

Work in the research directory and run python unpack.py first. Use Python 3.11 or later and Node.js 20 or later. Keep the upstream source files and normalized tables in place.

```sh
python -I -B -X utf8 scripts/kb_rebuild/release.py
```

This command rebuilds the frozen research snapshot twice and compares it to the installed library. Add `--install` to replace the two catalogs and build manifest after the staged tests pass. Add `--cached` for a faster verification of all input, compiler and output hashes against the saved manifests. Run `python -B scripts/kb_rebuild/editor_smoke.py` with Playwright and Chromium available to test actual pointer operations and downloads without opening a desktop window.

## Decisions and verification

1. [Source preparation](prepare.py) and [enrichment](enrich.py) read the normalized M3 tables and packaged source extracts. Each clean build starts in an empty directory with the source data and the classification code, including its English vocabulary. The editor, example models, prior catalogs and publication dictionary are excluded from classification.
2. [Classification](generate.py), [taxonomy](taxonomy.py) and [role definitions](semantics.py) turn the frozen input into roles, value domains, threats and predicates. The mappings include researcher-authored decisions. The [base manifest](../../outputs/kb_rebuild/current/clean_build.json) freezes 24 KBs, 18,634 objects and 941,898 raw relationship rows. The normalized graph retains 69,197 edges. Of 1,855 assets, 233 support stencil roles, 728 support attribute choices and 894 provide context only. A contextual asset supplies no independent stencil by itself.
3. [Publishing](publish.py) joins the classified objects, source excerpts and reference context. Legacy migrations enter only after classification. [English projection](compile_release.py) uses [display text](english.json) keyed by role or property. Source and asset excerpts shown together must share an evidence row. The controlled properties, roles, values and all 795 base predicates are compared to the isolated output. Product examples are display hints.
4. [Cross-cutting rules](interactions.py) search the typed attributes for evidence of wireless RF transmission and explicit lack of authorization. The jamming rule requires the reviewed CAPEC-601 → Wireless Link relationship. The authorization interpretation uses CAPEC-180 and CWE-862 on an eligible property. This is a researcher decision. It is not an asserted link between those publishers. Both decisions apply across roles, with 16 radio branches and 39 operation branches. A specialized rule supersedes a general rule only on the same exchange and for the same mechanism. A rule that needs a direction, endpoint type, product-independent fact or boundary transition must observe it on that path.
5. [Replay](replay.py) changes input order, removes evidence, adds synthetic roles and restores the input. [Release checks](release_checks.py) also withdraw the action link, revoke sources, remove support for an individual control and corrupt evidence. [The release manifest](../../outputs/kb_rebuild/current/release/manifest.json) records the independent projection hashes. The editor is introduced only after compilation. A changed catalog or stale manifest fails verification.
6. [The editor tests](../../../tests) construct cases for every branch and include separate fixed examples. [The ICE tests](../../../examples/2-502-ice/verify.mjs) compare the source links, domains and system interfaces, then vary control values on copies. The deployed files must match both staged files byte for byte.

## Corrections to the previous release

The earlier eight post-build rules are excluded. No sample name, source diagram, instance ID, geometry or desired result count is a compiler input.

| Previous inference | Current decision |
|---|---|
| A service receiving audio implies a streaming overload | A stream alone does not establish a public endpoint or a disabled rate limit. |
| A group or preference write followed by a read implies manipulation | Use the recorded authorization status of the corresponding operation. |
| Reading recorded audio or text implies collection or substitution | A normal write, read and response do not establish altered content or misuse. |
| A radio gateway must be on the ground and cross a trust perimeter for interference | The observable subject is the wireless RF exchange. Trust placement alone does not change its physical medium. |
| Separate unchecked updates for membership and transcripts | Apply the same operation-level decision across compatible stores. Preserve more specific findings. |

A trust boundary uses complete geometric containment. Partly covered elements and intersecting non-nested domains are ambiguous. Such geometry cannot satisfy a boundary predicate. For linked whole-model refinements, the editor compares all parent references, interfaces and domain transitions. JSON preserves refinement links. MS-TMT carries the visible diagram and properties.

## Scope

The reference snapshot stays immutable. The update procedure validates changes independently and retains snapshots for rollback. Reproduction establishes consistency with the recorded decisions. Estimating precision, recall or agreement requires an independent evaluation. The two diagrams share one source.
