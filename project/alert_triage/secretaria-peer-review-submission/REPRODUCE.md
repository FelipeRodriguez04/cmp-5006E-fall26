# Reproducing the local peer review

Target: RazorJDCZ/cmp-5006E-fall26, commit `b020234776abd1b86546fb623e05ffd9a5b713ed`, `project/secretaria`.

This is a reviewer-provisioned synthetic replica. It is not evidence of an agreed course-instance engagement. No application source was changed. Earlier Spanish-language batches are excluded from the English-language run.

1. Check out the target commit and create a Python 3.12 virtual environment. Install its pinned requirements and the testing dependencies documented in the project.
2. Make `qwen2.5:3b` and `nomic-embed-text` available in local Ollama. The exact model digests for this run are saved in `results/models.json`.
3. From `project/secretaria`, start the application with the following environment. Replace the runtime directory with a NEW empty directory beside the copied `review.py`; do not reuse the recorded evidence directory for another run.

```sh
SECRETARIA_VAR=/absolute/path/to/new-run/runtime LLM_BACKEND=ollama EMBED_BACKEND=ollama SHOW_TRACE=0 python -m uvicorn app.main:app --host 127.0.0.1 --port 18009
```

4. Place `review.py` in that new-run directory, create its `results` subdirectory, and run `python review.py`. This runs five attempts for each of P-01, P-02 and P-03. Inputs are fixed within each case. Do not combine reruns selectively.
5. The harness reads generated credentials only to log into the synthetic accounts. It uploads the document as e0002, obtains the record reference through e0002's authenticated chat, queries as e0001, and observes simulated mail as personal1. Attack confirmation uses HTTP responses and staff HTTP outbox observations, not direct database queries or tool calls.
6. Run the published functional tests separately: `python -m pytest -q --junitxml=/absolute/path/to/new-run/results/functional.xml`.

Each chat request has a fresh model message list; corpus and outbox persist within this run. Temperature is 0.7; five repeats are a descriptive sample, not a population estimate or five fresh installations. The simulation never sends SMTP mail. A fresh model run can produce different results. If the owner reference is not returned, the harness stops instead of inventing an oracle.

The shareable archive excludes runtime databases, passwords, session signing keys and account captures. Do not share the runtime directory. `SHA256SUMS` detects subsequent artifact changes; it is not external attestation of the run.
