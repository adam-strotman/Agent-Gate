# AgentGate — Policy-as-Code AI Security Gateway

Live URL: https://agent-gate-d7o.pages.dev/

Live interactive web app demonstrating how enterprises secure AI agents **outside** the model prompt using RBAC, Pre-LLM DLP/PII scrubbing, Indirect Prompt-Injection filtering, Human-in-the-Loop (HITL) approval gates, and structured SIEM telemetry.

## Stack & Security Hygiene
- **Frontend:** Vanilla JavaScript (ES Modules), zero third-party npm dependencies.
- **Serverless & AI:** Cloudflare Pages Functions (`functions/api/gateway.js`) + Cloudflare Workers AI (`@cf/meta/llama-3.1-8b-instruct`) with deterministic fallback.
- **AppSec:** Strict Cloudflare Pages CSP headers (`public/_headers`, zero inline scripts/styles) and automated `node:test` security unit tests.

## Run Tests Locally
~~~bash
npm run check
npm test
~~~
