
<div align="center">

# TerraSecRepair

**A Hybrid SAST and RAG Framework for Automated Infrastructure as Code
Security Analysis and Remediation**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Checkov](https://img.shields.io/badge/SAST-Checkov%203.3.17-0072B2)
![LLM](https://img.shields.io/badge/LLM-OpenRouter-7A5AA8)
![License](https://img.shields.io/badge/License-MIT-2F855A)

*Scan → Retrieve → Repair → Validate. One call, one file, one verdict.*

![Architecture](docs/architecture.png)

[![Demo](https://img.shields.io/badge/▶_Watch-the%20demo-C53030)](https://github.com/user-attachments/assets/82b34e41-778f-4a77-9802-e257d4a02e0c)

</div>

## Why

IaC scanners find thousands of cloud misconfigurations but fix none of them, and
LLMs asked to fix findings hallucinate rule identifiers, flag clean files, and
produce patches that look right while clearing nothing. TerraSecRepair grounds
the model instead:

1. **SAST anchoring** — Checkov 3.3.17 (pinned) produces candidate findings; the
   model must verify or refute each one and may add findings the scanner missed.
2. **RAG grounding** — BM25 retrieval over 595 scanner check cards; the model
   names the right rule and follows its documented remediation.
3. **Deterministic validation** — every patch must pass the same gate in all
   three entry points (CLI auditor, CI merge gate, playground): no scanner
   suppression comment (`checkov:skip` / `trivy:ignore`), valid HCL parse,
   every original resource preserved, and then a **re-scan with the same
   pinned scanner**. A fix only counts when the target checks disappear and
   nothing new appears. A patch that mutes the scanner, does not parse, or
   deletes a resource is rejected outright and every candidate finding counts
   as persisting.

> The green/red verdict is decided by the deterministic gate and the re-scan,
> not by the model.


## Quick start

```bat
git clone https://github.com/alexamben/TerraSecRepair.git
cd TerraSecRepair
pip install -r requirements.txt
copy .env.example .env        & rem paste your OpenRouter key

python demo_audit.py examples\insecure_s3_public_access.tf --model qwen3.8-flash --mode hybrid
python -m streamlit run playground_app.py
```

- `demo_audit.py` audits any `.tf` file from the command line and prints the
  validation report.
- `playground_app.py` opens the interactive playground: pick a file or paste your
  own, choose any model/mode, compare conditions side by side.

## Scan a GitHub repository

Every entry point also accepts a GitHub URL — a whole repository (audits every
`.tf` file), a subdirectory, or a single file:

```bat
python demo_audit.py https://github.com/terraform-aws-modules/terraform-aws-s3-bucket
python demo_audit.py https://github.com/terraform-aws-modules/terraform-aws-s3-bucket/blob/main/main.tf
python ci_audit.py --repo https://github.com/owner/repo --fail-on high
```

The playground has the same option (paste a URL instead of a file), and the CI
workflow can be triggered manually from the Actions tab with a `repo_url` input
to audit any repository. Public repositories need no credentials; private ones
are fetched with the `GITHUB_TOKEN` environment variable. Repositories are
downloaded as a tarball — `git` is not required.

Cost per new audit: **~$0.0003** (Qwen3.8-Flash / Llama-4-Maverick) to
**~$0.015** (GPT-5.6). Repeated runs are free — responses are cached by prompt
hash in `cache/`.

## Example

`examples/insecure_s3_public_access.tf` fails four Checkov checks
(CKV_AWS_53–56). The hybrid pipeline repairs it in one call:

```diff
  resource "aws_s3_bucket_public_access_block" "api_docs" {
    bucket                  = aws_s3_bucket.api_docs.id
+   block_public_acls       = true
+   block_public_policy     = true
+   ignore_public_acls      = true
-   restrict_public_buckets = false
+   restrict_public_buckets = true
  }
```

See [`examples/repaired_s3_public_access.tf`](examples/repaired_s3_public_access.tf)
for the full validated patch (4/4 targets eliminated, zero regressions).

## Configuration

| Variable | Purpose |
|---|---|
| `OPENROUTER_API_KEY` | OpenRouter key (`.env`); models: GPT-5.6, GPT-4o, Llama-4-Maverick, Qwen3.8-Flash |
| `assets/kb_cards.json` | Knowledge base: 595 scanner check cards (id, title, severity, guidance) |
| `cache/` | Prompt-hash response cache; makes every run replayable and free |

Checkov is **pinned at 3.3.17** — validation verdicts are only reproducible under
this version.

## Benchmark snapshot

| Metric | LLM only | Full hybrid |
|---|---|---|
| Finding-level F1 (best model) | 0.37 | **0.80** |
| Valid-fix rate over all 70 vulnerable files (best model) | 34% | **53%** |
| False alarms on clean files | 30.6–61.1% | **5.6–38.9%** |
| Full 4×4×106 study cost (billed once per distinct prompt) | — | **$7.07** |

*Full methodology, ablations, and statistics in the accompanying manuscript.*

## Citation

If you use TerraSecRepair in your research, please cite the accompanying paper
(citation will be finalized upon publication):

```bibtex
@article{terrasecrepair,
  author  = {Chanaa, Mehdi and Khiri, Soufiane and Achbarou, Omar and Lachgar, Mohamed and Atlas, Abdelghafour},
  title   = {{TerraSecRepair}: A Hybrid {SAST} and {RAG} Framework for Automated Infrastructure as Code Security Analysis and Remediation},
  journal = {SoftwareX},
  year    = {2026},
  doi     = {10.1016/j.softx.2026.103367}
}
```

## CI / merge gate (GitHub Actions)

The repo ships with a workflow (`.github/workflows/terrasecrepair-audit.yml`)
that runs the full hybrid pipeline on **every Terraform file changed in a pull
request**, posts the audit report as a PR comment and job summary, and **blocks
the merge while unvalidated `HIGH`+ findings remain** (configurable via
`--fail-on`). The gate applies the same patch validation as the CLI auditor
and the playground — a patch that contains a suppression comment, does not
parse, or deletes an existing resource is rejected, and its findings count as
persisting.

One-time setup: add a repository secret `OPENROUTER_API_KEY` with your OpenRouter
key (Settings -> Secrets and variables -> Actions). Then open a PR touching any
`.tf` file and the audit job runs automatically.

Local dry run of the exact CI command:

```
python ci_audit.py --files examples/insecure_s3_public_access.tf --fail-on high
```



## Reproducing the study

The `evaluation/` folder holds the study harness and every result JSON:
`run_experiments.py` (grid), `evaluate.py` (scoring), `stats.py` (paired tests),
`check_retrieval.py` (retrieval recall). `evaluation/results/` contains the seeded
106-file split, the SAST outputs, per-run records (`eval_runs.json`), and the
per-cell raw responses; `evaluation/prompt_response_archive/` holds the 1,408
distinct prompt-keyed responses. With no API key set, the harness replays the
archived responses exactly:

    pip install -r requirements-lock.txt
    python evaluation/evaluate.py
    python evaluation/stats.py
