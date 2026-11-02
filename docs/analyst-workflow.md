# Analyst workflow

1. Import a SARIF/FPR file or configure a scanner connector.
2. Filter the Hypothesis Base by repository, severity and finding class.
3. Select a playbook and start a validation run.
4. Open a finding to inspect scanner records, source evidence, provenance and AI assessments.
5. Record a human decision or review the proposed disposition.

Scanner text is untrusted input. A model verdict is an assessment, not proof of exploitability.
Missing source or unresolved evidence can lead to an inconclusive result and human review.
The source revision and citation checks make limitations visible.

The offline demo uses authored fixtures. It does not contact a scanner or establish model accuracy.
