# Sentinel Lite — Dataset v1.0

**Purpose:** synthetic training and held-out testing for offline defensive incident-report triage. The model supports human analysts and does not execute actions or replace security professionals.

| Split | Rows | Distinct case narratives |
|---|---:|---:|
| train.jsonl | 240 | 80 |
| valid.jsonl | 40 | 40 |
| eval.jsonl | 60 | 60 |

All data is synthetic, created for this project, with no real organizational or personal data. Train contains three surface-format variants per case narrative; validation and evaluation contain one report per narrative. No exact normalized report is shared between families. The splits use the same author and rubric and cover similar incident archetypes, so do not interpret these results as independent real-world generalization. The evaluation set must remain frozen and excluded from fine-tuning or hyperparameter selection. If any evaluation example is used for model improvement, move it out of the final test set and create a fresh test set.

## Format

Chat JSONL with exactly three messages: system, user, assistant. Assistant content is a string containing an eight-field JSON object. See SYSTEM_PROMPT.txt for the complete rubric. The system prompt is intentionally identical for all experiments. Use this prompt for the demo as well as training and evaluation.

## Validation

The build checks row counts, roles, parseability, eight required fields, types, enum values, severity/escalation consistency, normalized uniqueness and cross-split lexical overlap. The ZIP includes a line-to-family manifest and SHA-256 checksums in dataset_stats.json. The Qwen tokenizer length and starter repository compatibility must still be verified in Colab before training. Labels are hand-designed synthetic references, not independently verified practitioner annotations.

## Evaluation

Run the 4-bit base and fine-tuned model on the same 60 eval prompts using the same template, prompt and deterministic decoding settings. Retain raw outputs, errors, latency, artifact size and hardware. Use score_triage.py against the notebook's comparison.json and this frozen eval.jsonl. Report strict JSON/schema rate, category, severity, escalation and exact normalized asset set accuracy as separate metrics. Count failure outputs in every denominator.

Audit all high/critical references for missed escalation, and manually review factual summaries, reported vs. possible impact, missing-information relevance and whether recommendations are safe, defensive and appropriately qualified. Exact asset matching penalizes equivalent synonyms: report this limitation; do not silently adjust predictions. Document both successes and failures. After export, run the same tests on the quantized GGUF locally and report them separately from pre-export results.

## File list

- train.jsonl, valid.jsonl, eval.jsonl: upload only these three to notebook dataset loader.
- SYSTEM_PROMPT.txt: inference and training rubric.
- dataset_stats.json, family_manifest.jsonl: provenance, counts and checksums.
- score_triage.py: offline comparison scorer.
- build_dataset.py, refinement_cases.py, build_dataset_v1.py: source narratives and reproducible build; run python build_dataset_v1.py to rebuild.
- HANDOVER.md: project checkpoint and next steps.
