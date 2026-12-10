# AI design

## Current state

AI inference is deliberately deferred. The desktop's `AIReviewer` contract is not an active provider, and deterministic rules/correlation do not depend on AI.

## Organization Edition boundary

Organizational accounts, server ingestion, and RBAC do not enable AI or transmit data to an AI provider. Any future AI feature needs a separate provider design, explicit per-organization data-sharing policy, least-privilege access to investigation context, retention rules, audit events, and user/operator consent. Credentials must be stored outside source and ordinary logs. AI output must not replace deterministic severity or authorization decisions.
