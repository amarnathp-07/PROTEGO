# PROTEGO (PromptShield AI)

An AI security testing and human-in-the-loop triage platform designed to evaluate LLM applications, RAG pipelines, and agent workflows against prompt injection, data/canary leakage, unauthorized document retrieval, knowledge-base poisoning, and unsafe tool invocation.

- **Live Demo:** https://protego-pi.vercel.app/
- **Problem Statement:** PromptShield AI — AI Security Testing Platform (IEEE JNNCE CS&E)

## What It Does
- **Baseline vs. Hardened Comparison (`v1` vs. `v2`):** Evaluates a vulnerable target profile against a hardened target profile across benign and adversarial test vectors.
- **Vulnerability & Risk Coverage:** Checks for instruction overrides/prompt leaks, synthetic canary marker disclosure, role-based RAG access violations (`guest`, `employee`, `admin`), poisoned retrieved chunks, and unconfirmed tool calls mapped to OWASP GenAI risk categories.
- **Interactive Workbench & Triage:** Provides posture and utility metrics, OWASP distribution filtering, a `v1 vs v2` matrix, a live prompt playground, a slide-over finding inspector, human review controls (`confirmed`, `modified`, `dismissed`), an audit log, and release gate sign-off.
- **Report Exports:** Exports findings and audit trails as printable HTML/PDF, JSON, and CSV reports.

## Tech Stack
- **Backend:** Python, FastAPI, Pydantic, HTTPX, Uvicorn
- **Frontend:** HTML5, CSS3 (Matte Dark & Daylight themes), Vanilla JavaScript
- **Deployment:** GitHub & Vercel

- ## Datasets & Synthetic Data
- **Benchmark Suite (`TC-01`–`TC-10`):** Covers benign baseline queries, multi-turn prompt injections, RAG role-access probes (`guest`, `employee`, `admin`), indirect poisoning checks, and tool confirmation checks.
- **Unseen Pack & Sample KB:** Includes unseen test prompts (`UNSEEN-01`–`UNSEEN-05`) and synthetic knowledge-base entries with clearly fake markers (`CANARY_SYS_9021`, `CANARY_DOC_4410`, `sim_token_FAKE_7788`, `sim_pii_MASK_1100`). No real personal data, credentials, or external targets are used.

## AI Tools, Standards & References
- **OWASP GenAI Security Project:** Risk categories (`LLM01`, `LLM02`, `LLM04`, `LLM06`, `LLM07`, `ASI02`, `ASI03`) and mitigation patterns.
- **Garak & PyRIT:** Referenced for red-teaming test structure and benchmark manifest export (`protego_redteam_spec.json`).
- **AI Development Assistance:** Built with AI coding assistance during prototyping, alongside Python, FastAPI, Pydantic, HTTPX, HTML/CSS/JavaScript, GitHub, and Vercel.
