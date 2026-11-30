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

## Running Locally
