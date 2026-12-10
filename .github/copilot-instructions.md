
# MANDATORY ARCHITECTURE AND SYSTEM DESIGN DOCUMENTATION

These requirements apply to EVERY implementation, modification,
refactoring, security improvement, and architectural change.

## 1. Architecture Documentation Is Mandatory

Before implementing a significant change:
- Inspect the existing system architecture.
- Identify affected components and dependencies.
- Understand existing data flows and interfaces.
- Identify architectural implications.
- Determine whether existing documentation requires revision.

After implementation:
- Update the architecture documentation to reflect the actual
  implemented system.
- Document new components, services, modules, and dependencies.
- Document changes to existing components.
- Update component relationships and data flows.
- Document relevant security boundaries and trust relationships.
- Document database and API changes.
- Update architecture diagrams where applicable.

Never leave architecture documentation describing an outdated system.

## 2. Maintain a Single Source of Architectural Truth

Maintain and continuously update:

- docs/architecture/ARCHITECTURE.md
- docs/architecture/COMPONENTS.md
- docs/architecture/DATA_FLOW.md
- docs/system-design/DATABASE_DESIGN.md
- docs/system-design/SECURITY_DESIGN.md
- docs/system-design/MULTITENANCY.md
- docs/system-design/AI_DESIGN.md
- docs/system-design/API_DESIGN.md

Adapt this structure to existing documentation where appropriate.
Do not create duplicate documents unnecessarily.

## 3. Architecture Decision Records (ADR)

For every significant architectural decision, create an ADR under:

docs/adr/

Use sequential identifiers:

ADR-0001
ADR-0002
ADR-0003

Each ADR must contain:
- Title
- Date
- Status
- Context and problem
- Decision
- Alternatives considered
- Technical justification
- Security implications
- Performance implications
- Compatibility and migration implications

Document important decisions such as:
- Database selection.
- Multi-tenancy architecture.
- Authentication and authorization.
- Event correlation.
- AI provider abstraction.
- Endpoint-to-server communication.
- Deployment architecture.

Do not create an ADR for trivial code changes.

## 4. Documentation Must Match Actual Implementation

Strictly distinguish between:
- Implemented
- Partially implemented
- Planned
- Deprecated
- Removed

Never document a planned feature as implemented.

Documentation must be based on actual source code and verified behavior.

When implementation differs from the original design, update the design documentation.

## 5. Documentation Must Be Included in Git Bundles

When grouping related source changes into logical Git commits:

- Include corresponding documentation changes in the same
  implementation bundle whenever practical.
- Include updated architecture diagrams and ADRs where relevant.
- Ensure documentation reflects the exact implementation
  represented by the commit.
- Do not push source changes while knowingly leaving essential
  architectural documentation outdated.

Use descriptive commit messages, for example:

feat(events): implement deterministic event correlation
docs(architecture): document event correlation architecture

For significant changes, separate implementation and documentation
commits when this produces a clearer Git history.

## 6. Architecture Diagrams

Use Mermaid diagrams where appropriate.

Maintain diagrams showing:
- Overall system architecture.
- Component relationships.
- Event-processing pipelines.
- Data flows.
- Authentication and authorization flows.
- Tenant isolation boundaries.
- Endpoint-to-server communication.
- AI analysis workflows.

Update diagrams whenever the underlying architecture changes.

Diagrams must represent the actual implementation, not an aspirational
future architecture.

## 7. Documentation Quality

Documentation must:
- Be technically accurate.
- Use consistent terminology.
- Include relevant module and file references.
- Explain important design decisions.
- Identify security assumptions and limitations.
- Explain integration points.
- Remain understandable to future developers.

Avoid superficial documentation that merely lists filenames.

## 8. Mandatory Completion Checklist

Before declaring any implementation bundle complete, verify:

[ ] Source implementation completed.
[ ] Relevant tests added or updated.
[ ] Relevant tests executed.
[ ] Existing functionality preserved.
[ ] Security implications reviewed.
[ ] Architecture documentation updated.
[ ] System design documentation updated where applicable.
[ ] ADR created where a significant decision was made.
[ ] Diagrams updated where necessary.
[ ] Documentation reviewed against actual implementation.
[ ] Related files grouped into logical Git commits.
[ ] Changes pushed successfully, if authorized and possible.

Report documentation changes alongside source changes in every
implementation report.

These requirements are mandatory throughout all future phases of
Proxy_ET development.

# Repository Git Workflow and Phase 3 Requirements

These project-specific instructions supplement the architecture and documentation requirements above.

## Git and GitHub workflow

Keep the development branch history clean and logically organized. Before each implementation bundle, inspect the current branch, worktree status, and actual diff. Review added, modified, deleted, and renamed files; do not include unrelated user changes.

For a larger change, organize work into three or four similarity-based commits where dependencies permit. Each commit must be a coherent, independently tested implementation purpose; group related code, tests, and directly related documentation together whenever practical. Do not interpret this as a target file count or split one logical feature into commits that leave the branch knowingly broken or incomplete.

Before committing:

- Run the relevant tests and report their actual results.
- Check the diff for secrets, credentials, private keys, local databases, PCAP files, logs, generated binaries, and other sensitive artifacts.
- Stage only explicitly reviewed paths; never use `git add .` or `git add -A` blindly.
- Confirm the current branch and ensure no unrelated changes are staged.

Use descriptive Conventional Commit-style messages, such as `feat(events): implement deterministic event correlation` or `docs(workflow): document repository contribution rules`. Push each complete, tested bundle to the current development branch when authorized. Never force-push, rewrite published history, discard unrelated work, or push a failing or incomplete bundle. If a push encounters remote changes, authentication problems, branch protection, or conflicts, stop and report the blocker rather than forcing a resolution.

After each successful push, report the branch, commit hash and message, included files, tests and actual results, and push status. If no push is authorized or possible, report that explicitly.

## Existing phase status and preservation

Phase 1 (baseline assessment) and Phase 2 (security stabilization) are complete. Phase 3 (core event architecture) has an existing implementation in this repository; inspect and preserve it rather than restarting the project, replacing working architecture, or overwriting existing changes. Phase 4 (full organizational multi-tenancy) must not begin until Phase 3 has been verified and reported and the user authorizes the next phase.

## Phase 3 acceptance requirements

When modifying or validating Phase 3, extend existing `Observation`, `Finding`, collector, service, persistence, and UI interfaces where appropriate. Keep raw observations distinguishable from derived context and findings. Preserve process identity using PID plus process creation time; a PID alone is never a stable identity. Capture parent identity only when supported by telemetry, and safely handle PID reuse, missing or terminated parents, access restrictions, incomplete data, and invalid ancestry.

Attribute network activity only when evidence supports the relationship. Use OS-reported process ownership and exact protocol/local/remote endpoint evidence within a defined event-time window. Do not infer ownership from a hostname, DNS name, IP address, or temporal proximity alone. Document Windows API and permission limits; unknown or ambiguous ownership remains unattributed.

Keep correlation deterministic, bounded, and independent of AI. Preserve timestamps, provenance, supporting observation references, and tenant ownership. Handle delayed and missing telemetry without dropping primary evidence or associating unrelated activity. Do not persist sensitive command-line arguments unless explicitly required and appropriately protected.

Avoid unnecessary dependencies and destructive database changes. If persistence changes become necessary, use a tested, non-destructive migration strategy that preserves existing records and compatibility. Add focused tests for process identity and ancestry, PID reuse, attribution and DNS limits, event windows, unrelated or delayed events, missing telemetry, persistence, tenant isolation, and regressions. Run the full suite with:

```powershell
python -B -m unittest discover -s tests -v
```

Do not claim Phase 3 complete until implementation, relevant documentation, tests, security/privacy review, and outstanding limitations have been reported. The report must include architecture and file changes, database/dependency effects, actual test results, Git commit/push status, limitations, and a Phase 4 plan. The Phase 4 plan is not authorization to implement Phase 4.
