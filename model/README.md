# Credit assurance model preparation

This branch preserves the recovered independent model and its 21 tests. It is preparatory input for PRD-023 / SRD FR-021 / AT-26, not a credit-service implementation or Release C acceptance.

Run the bounded model tests with:

```sh
python3 -m unittest discover -s tests/model -p 'test_*.py' -v
```

The model has no production imports. It covers fixed-Q accounting, sequence/retry uncertainty, local spending, stranded credits and positive epoch fencing. Seeded unsafe variants exercise duplicate grants, double spending, reclamation, stale epochs, advancement after unknown results and reject-all behavior. Missing provenance or exhausted exploration resources returns UNKNOWN.

Results apply only to the explored configuration/history. Production trace normalization and independently verified implementation histories remain outstanding; this model is not a universal proof or a measured performance result. Release order A, B, C remains unchanged.

Recovered source SHA-256:

- credits_model.py: d9a4a65091645e88d31a1ea18aec737c9301bf27da0fd3eece93d5b325aab83b
- test_credits_model.py: 6e2e6f98830fa5894f614de8878941c428b7950dd55f516aecaead89aec05202
