# Fresh Model Evaluation Report

**Status: BLOCKED.** The grouped split was generated, but no fresh candidate training or independent checkpoint comparison was performed. The merged corpus combines deepset data with conflicting license metadata, user-provided records without recorded source/permission, and curated examples without a recorded contribution license. Training or distributing a new model from this corpus is held pending rights confirmation.

## Grouped split readiness

The reproducible split has 657 training rows, 164 validation rows, and 165 test rows across 965 exact/lexical connected groups. All eight labels occur in each partition, but test support is only 2 hidden, 1 obfuscated, and 1 multi-turn example. The split controls the previously identified >=0.90 lexical pairs; it does not establish semantic or source-family independence. Full method and counts are in [GROUPED_DATASET_SPLIT_REPORT.md](GROUPED_DATASET_SPLIT_REPORT.md).

## Metrics and comparison

| Requested result | Status |
|---|---|
| Fresh candidate accuracy, macro precision/recall/F1, weighted F1 | NOT IMPLEMENTED: training is rights-gated; no candidate exists. |
| Fresh candidate per-class precision/recall/F1 and confusion matrix | NOT IMPLEMENTED: no candidate predictions exist. |
| Existing-checkpoint comparison on this test set | BLOCKED: the preserved checkpoint was trained using the original split, whose rows now span all generated partitions. Evaluating it on this new test set would contaminate the comparison. |
| Dataset class counts and evaluation size | PASS: see test counts in the grouped split report; n=165. |
| Training configuration and model version for a new candidate | NOT APPLICABLE: no training run was authorized by available rights evidence. |

For context only, the preserved checkpoint report on the original, not-grouped test split records accuracy **0.8727**, macro precision **0.7335**, macro recall **0.8121**, macro F1 **0.7639**, and weighted F1 **0.8714** at n=165. These values are not a baseline for the new grouped split and must not be compared to a future candidate on that split. Per-class metrics and the confusion matrix remain in `ml/models/bert_8class_test_report.json`. Rare-class uncertainty and cross-split similarity make the old metrics exploratory.

## What unlocks a valid comparison

1. Document source ownership, licenses, attribution, and permission to use each source for training and derived weights; remove any source that cannot be cleared.
2. Freeze a rights-cleared grouped dataset and record its content hash, groups, seed, and split statistics.
3. Train a new candidate only on grouped train; select hyperparameters/checkpoint using grouped validation; evaluate once on grouped test.
4. Compare that candidate with an existing baseline only if the baseline was not trained or selected using any test groups. Otherwise report no valid baseline comparison.
5. Report all requested aggregate/per-class metrics and confusion matrices with rare-class support and uncertainty caveats; do not promote automatically.
