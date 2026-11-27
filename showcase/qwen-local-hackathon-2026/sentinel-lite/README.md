# Sentinel-Lite

## What it does

Sentinel-Lite is a local defensive cybersecurity incident-triage assistant. It transforms unstructured English reports into an eight-field JSON report and compares AI severity against an auditable rule-based policy using analyst-confirmed facts. No response actions are executed; an analyst reviews every result.

## Why we built it

Incident reports may contain sensitive context. A compact model running locally reduces reliance on cloud inference. Fine-tuning improves structured output consistency and domain-specific classification. The independent evidence policy makes disagreement visible rather than pretending the language model is infallible.

## Dataset

[Sentinel-Lite dataset v1.0](https://github.com/MansoorAhmadJan/Sentinel-Lite/tree/main/sentinel-lite-dataset-v1.0), synthetic authored reports, 240 train (80 underlying narratives, three variants each), 40 validation, 60 evaluation. Apache-2.0 project license. The build scripts check schemas, references and split separation. Labels are authored references, not independently verified practitioner annotations.

## Training

Qwen/Qwen3-1.7B; loaded base revision `a972f4304f86a0a705d35b378d7a7675d58063a7`; catalog revision `70d244cc86ccca08cf5af4e1e306ecf908b1ad5e`. Unsloth QLoRA on Google Colab Tesla T4 (14.56 GiB VRAM); 3 epochs, 180 steps, rank 16, alpha 32, learning rate 0.0002, maximum sequence length 1024, batch size 1, gradient accumulation 4, seed 42. Original training duration recorded as 320.13 seconds. Python 3.13.16; Unsloth 2026.11.12, Unsloth Zoo 2026.11.12, Torch 2.14.1+cu130, Transformers 4.57.6, TRL 0.22.2, PEFT 0.21.2 and Datasets 4.3.0. Export took 715.74 seconds in the later recovery session.

## Run it locally

[Public GGUF model](https://huggingface.co/MansoorAhmadJan/Sentinel-Lite-Qwen3-1.7B-GGUF). Download `sentinel-lite-final.gguf` (1.11 GB) and run via Ollama; the packaged Modelfile contains the complete system prompt. The local run was tested on Windows with 32 GB RAM; runtime context and peak inference VRAM were not measured. Training used a 1024-token sequence length.

```powershell
git clone https://github.com/MansoorAhmadJan/Sentinel-Lite.git
cd Sentinel-Lite
Invoke-WebRequest "https://huggingface.co/MansoorAhmadJan/Sentinel-Lite-Qwen3-1.7B-GGUF/resolve/main/sentinel-lite-final.gguf" -OutFile models/sentinel-lite-final.gguf
python -m pip install -r requirements.txt
cd models
ollama create sentinel-lite-v2 -f Modelfile.v2
cd ..
python -m streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

## Before and after

Actual same-prompt outputs from the pre-export evaluation (base adapter disabled versus trained adapter enabled, deterministic generation).

**Prompt:** Privacy staff confirmed a large set of restricted clinical files was published publicly and copied by unauthorized recipients.

**Base output:**

```json
{
  "category": "data_exposure",
  "severity": "high",
  "affected_assets": ["clinical files"],
  "incident_summary": "A large set of restricted clinical files was published publicly and copied by unauthorized recipients.",
  "observed_impact": "Confirmed data exposure and unauthorized access to sensitive clinical information.",
  "missing_information": ["Details on the scale of the exposure, affected individuals, and the nature of the unauthorized copies"],
  "recommended_actions": [
    "Contain the breach by isolating affected systems and notifying relevant stakeholders.",
    "Conduct a forensic investigation to determine the source and method of the breach.",
    "Reassess access controls and encryption protocols for sensitive data.",
    "Notify regulatory authorities and affected patients if required by law.",
    "Implement additional monitoring and encryption for clinical data."
  ],
  "escalation_required": true
}
```

**Fine-tuned output:**

```json
{"category": "data_exposure", "severity": "critical", "affected_assets": ["restricted clinical files"], "incident_summary": "Confirmed significant unauthorized disclosure and copying of restricted clinical files.", "observed_impact": "Restricted records publicly published and copied by unauthorized recipients.", "missing_information": ["affected patients", "recovery status"], "recommended_actions": ["Escalate immediately to incident response and privacy teams", "Preserve evidence"], "escalation_required": true}
```

The reference severity is critical. The base model predicted high and the fine-tuned model predicted critical. Exact asset matching can penalize equivalent wording (here: clinical files versus restricted clinical files).

| Metric | Base | Fine-tuned pre-export | Local V2 |
| --- | ---: | ---: | ---: |
| Schema compliance | 80% | 100% | 100% |
| Category | 55% | 85% | 78.3% |
| Severity | 41.7% | 83.3% | 80% |
| Exact assets | 31.7% | 93.3% | 95% |
| Escalation | 61.7% | 95% | 93.3% |

60 synthetic cases; some were inspected in development, so results are descriptive, not an untouched independent test. Local V2 uses a revised prompt and different runtime/settings. Independent policy unit tests: 10/10 passed; not a model accuracy claim.

## What we learned

Fine-tuning improved structured reporting, but the model can still underestimate confirmed exposure, overrate some missing-device reports and infer unsupported assets. Explicit analyst-supplied evidence rules and mandatory review help manage disagreement. This experimental prototype must not replace an incident-response professional.

## Team

[Mansoor Ahmad Jan](https://github.com/MansoorAhmadJan). Credit: Qwen, Unsloth, Ollama, Streamlit and the finetune-anywhere starter workflow.
