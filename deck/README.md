# Zkre — runtime entropy evidence presentation

The current **23-slide presentation** follows the [paper](../pdf/zkre_entropy_evidence.pdf), including its implementation boundaries.

- [Editable PowerPoint](zkre-concept.pptx)
- [Presentation PDF](zkre-concept.pdf)
- [Integration specification](../docs/integration_specification.md)
- [Linux setup and demo guide](../docs/linux_demo.md)

## Contents

1. Motivation and Zkr seed / Zkre binding contract
2. Architectural rationale and evidence contents
3. Boot, transaction and continuous evidence
4. RATS, DICE, CoVE and external SPDM integration diagrams
5. Five use cases and evidence-to-decision flow
6. Current signed Salus flow and capture/payload formats
7. Verification, failure/recovery scenarios and trust limits
8. Proposed continuous supervision and software responsibilities
9. Recorded Linux validation and reproducible demo commands
10. Remaining engineering boundaries and reference materials

Diagrams, connectors and tables are editable PowerPoint objects. Speaker notes
record sources and qualifications. The current Salus demo uses public diagnostic
samples; private guest key generation, production DICE-chain verification and
continuous checkpoint export are not claimed as implemented. Slide 18 records
existing Linux validation at code revision 2ffd603; rebuilding this deck does not
rerun those simulations.

## Build

The source is `build_deck.mjs`; `build_deck.py` is a compatibility launcher.
Install or provide the `@oai/artifact-tool` Node package:

```sh
ARTIFACT_TOOL_NODE_MODULES=/path/to/node_modules node deck/build_deck.mjs /path/to/output
libreoffice --headless --convert-to pdf --outdir /path/to/output /path/to/output/zkre-concept.pptx
```

An installed local package also works without the environment variable. Set
`ZKRE_RENDER_DIR=/path/to/previews` to export individual PNG previews. Render and
inspect all slides after changes, then publish the matching PPTX and PDF.

## Historical material

`legacy-concept.pptx` (16 slides) and `legacy-outreach.pptx` (2 slides) preserve
the pre-seed design. Their instruction set, 224-byte bank and Apple Silicon
walkthrough are not current seed-port instructions. The old concept source is
`build_legacy_deck.mjs`; the outreach builder and shared Python style remain
historical. Slide 21 in the current deck labels the historical application demo
explicitly; its Linux reproduction recipe remains separately unvalidated.
