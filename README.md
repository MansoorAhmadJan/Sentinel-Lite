# Sentinel-Lite

Privacy-first, local defensive security incident triage using a fine-tuned Qwen3-1.7B model. Built by Mansoor Ahmad Jan for the Qwen Local Hackathon 2026.

## What it does

Sentinel-Lite turns an English incident narrative into an eight-field structured report covering category, severity, affected assets, summary, observed impact, missing information, defensive recommendations and escalation. The local Streamlit interface compares the AI's severity with a deterministic policy based on **analyst-verified evidence**. Disagreements and unmatched asset names are flagged for review. It does not execute any response action.

**Model:** [Sentinel-Lite Qwen3-1.7B GGUF](https://huggingface.co/MansoorAhmadJan/Sentinel-Lite-Qwen3-1.7B-GGUF)

## Integration with CTMS

Sentinel-Lite V2 is also integrated into [CTMS — Security Operations Platform](https://github.com/MansoorAhmadJan/THREAT-Mangment-System) as an optional, locally hosted incident triage assistant. Analysts can request a summary, suggested severity, missing information and defensive recommendations from an incident record. The results are advisory and do not modify incidents or execute actions.

The integration was demonstrated on two synthetic incidents and shipped with CTMS's 131 passing regression tests. These tests verify application behavior, not model accuracy.

## Run locally

Prerequisites: Python 3.12, Ollama (tested on Windows with 0.40.18), and approximately 1.11 GB for the model plus runtime storage. Install Ollama first and start its local service.

1. Clone this repository.
2. Download `sentinel-lite-final.gguf` from the Hugging Face model repository and place it in `models/`.
3. From the project root, run:

```powershell
python -m pip install -r requirements.txt
cd models
ollama create sentinel-lite-v2 -f Modelfile.v2
cd ..
python -m streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Open http://127.0.0.1:8501. Enter a synthetic incident, select only verified evidence, and analyze. No cloud inference API is required. Do not enter real passwords, tokens or authentication codes.

## Architecture

Incident narrative → local Qwen3 → JSON schema and consistency validation → AI report.

Analyst-confirmed facts → deterministic severity policy → policy decision alongside the AI prediction → human review.

The policy is not a second trained model or an automatic detector of facts. When no policy condition is verified, it returns the model's provisional severity. Human review is required in all cases.

## Training and data

- Base: Qwen/Qwen3-1.7B
- QLoRA via Unsloth, Google Colab Tesla T4
- 240 training examples, 40 validation examples, 60 evaluation examples
- Three epochs, 180 optimizer steps, rank 16, alpha 32, learning rate 0.0002, sequence length 1024, batch size 1, accumulation 4, seed 42
- Merged and exported as Q4_K_M GGUF, 1,107,409,408 bytes
- Model SHA-256: `41ed90ee897f929c02ddf184445786bd9f490634b13f2083a434b6283e498b21`

The [synthetic dataset](sentinel-lite-dataset-v1.0/DATASET_README.md) contains authored defensive incident narratives. Train contains surface variants, not 240 unique underlying incidents. Sources and the offline scorer are included. Training used the organizer's [starter workflow](https://github.com/junaiddshaukat/finetune-anywhere).

## Evaluation

60 synthetic evaluation reports. Local V2 uses the exported GGUF plus revised system instructions; decoding and runtime differ from the pre-export comparisons.

| Metric | Base | Fine-tuned, pre-export | Local V2 |
| --- | ---: | ---: | ---: |
| Schema compliance | 48/60 (80%) | 60/60 (100%) | 60/60 (100%) |
| Category | 33/60 (55%) | 51/60 (85%) | 47/60 (78.3%) |
| Severity | 25/60 (41.7%) | 50/60 (83.3%) | 48/60 (80%) |
| Exact asset match | 19/60 (31.7%) | 56/60 (93.3%) | 57/60 (95%) |
| Escalation | 37/60 (61.7%) | 57/60 (95%) | 56/60 (93.3%) |

The local results are saved in [local-evaluation.json](local-evaluation.json). Some evaluation examples were inspected during development; these figures are descriptive, not an untouched independent test or evidence of real-world generalization. The policy passed 10/10 unit tests on supplied evidence flags; this is not an end-to-end accuracy claim.

```powershell
python test_policy.py
python evaluate.py
```

## Limitations

Experimental decision support only. Severity and category predictions can be wrong, narratives can be misinterpreted, and exact asset matching is sensitive to wording. Schema validation does not establish factual accuracy. Analysts must verify all facts and independently decide whether to escalate, especially when AI and policy disagree. Never use this prototype as the sole authority for incident response.

## License and attribution

Apache-2.0. Base model by the Qwen team. Training workflow adapted from finetune-anywhere; see its upstream repository for attribution and licensing.

Author: [Mansoor Ahmad Jan](https://github.com/MansoorAhmadJan).
