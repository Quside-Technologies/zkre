# Reference documents

The historical ZKee structure PDFs use `legacy-` filenames and retain their
original contents and revision numbers. They describe earlier proposals, not the new seed-binding wire format.

- **v6 review revision**: [PDF](legacy-entropy-evidence-structure-v6.pdf), based on Jordi Prieto's proposal and Suresh Sugumar's nine-point feedback. Prepared for Jordi's review; not yet author-approved.
- **Original v5 proposal**: [PDF](legacy-entropy-evidence-structure-v5.pdf), preserved unchanged.

Document revision v6 retains **encoded bank format 5: 28 RV64 words / 224 bytes**.
Its integration contract is preserved in [the integration specification](../integration_specification.md).
The revision incorporates profile-local estimator identity, capability/runtime
separation, ungated health and alarms, mappings to existing evidence frameworks,
independent payload/transport compatibility, the legacy compact-bank limitation
and explicit unavailable values in software APIs. It preserves the complete bank
layout and adds verified reference links.

To rebuild that historical v6 PDF, install ReportLab and run
`python3 docs/references/build_structure_v6.py` from the repository root.
Review all rendered pages after changing its source.

The companion paper follows the two-column research-paper structure of:

Markku-Juhani O. Saarinen, G. Richard Newell and Ben Marshall,
*Development of the RISC-V Entropy Source Interface*, 11 November 2021 preprint,
subsequently published in Journal of Cryptographic Engineering (2022).
[Author-hosted PDF](https://pqshield.com/wp-content/uploads/2022/01/2020-866.pdf).

This is an individually authored research paper, not a template that confers
RISC-V committee authorship or endorsement. The new paper uses an ordinary LaTeX
article layout; publisher branding is not reproduced. The confirmed author list and Quside Technologies S.L., Barcelona affiliations
are included in the companion paper.
