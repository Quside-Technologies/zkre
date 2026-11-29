# Historical ZKee — Entropy Evidence slides

**ZKee Concept** (`legacy-concept.pptx`) is the historical sixteen-slide presentation and demo walkthrough. It describes
the pre-seed architecture; use the [ZKre companion paper](../pdf/zkre_entropy_evidence.pdf)
and [migration status](../docs/integration_specification.md) for the current design.
The historical deck covers:

1. Why entropy evidence matters
2. Platform and on-chip entropy evidence: SPDM and ZKee
3. An illustrative entropy-evidence report
4. Why an architectural interface, including the CSR/MMIO alternative
5. Concept and four-instruction interface
6. Architecture and platform trust boundary
7. Broader application use cases and implementation status
8. Demo 1 key/secret release and Demo 2 Salus diagnostics
9. Guest request and signed-evidence sequence
10. Static claims and live evidence-bank state
11. Remote verifier decision flow
12. Failure and recovery timelines
13. Salus and host-model application demo coverage
14. Repository, prerequisites and preparation
15. Demo 1 folder and build/run commands
16. Demo 2 folder and build/run commands

Diagrams and connectors are native editable PowerPoint objects. Sources and
technical qualifications are in speaker notes. Commands are visible on slides
14–16; full first-time setup remains in [the run guide](../integration/README.md).
The two-slide `legacy-outreach.pptx` is historical outreach material. Neither deck has been ported to the Zkr seed contract.

The historical call deck source is `build_deck.mjs`; `build_deck.py` is a compatible
launcher. It uses `@oai/artifact-tool` in the supplied artifact runtime:

```sh
ARTIFACT_TOOL_NODE_MODULES=/path/to/runtime/node_modules node deck/build_deck.mjs /path/to/output
```

An installed local `@oai/artifact-tool` package also works without that variable.
The generated PPTX should be rendered and inspected after content changes.
The older outreach builder and shared visual style remain for history; current
call-deck content follows `docs/integration_specification.md` and
`docs/use_cases.md`, rather than the earlier instruction-only narrative.

The opening adapts the problem and trust-boundary narrative from the original user-provided `ZKae.pdf` (pages 2–4), with current ZKee naming and implementation boundaries. Illustrative entropy values are not demo measurements.
