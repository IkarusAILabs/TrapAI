# Baseline report (2027-01-01)

1. **Repository state.** None existed. No TrapAI repository or mention was found on the development machine or in the IkarusAILabs GitHub organisation, so this is a new codebase.
2. **Worth preserving.** Nothing in TrapAI. From sister projects: SafeAI's manifest contract v1 (used as is), its dependency discipline and pinned CI actions, and HaltAI's `src/` layout and lint style.
3. **Gaps.** Everything in the directive.
4. **Approach.** One monorepo, four Python packages, standard library only. See [DECISION_LOG.md](DECISION_LOG.md).
5. **Dependencies between workstreams.** Personal and Corporate depend only on core contracts. See [ROADMAP.md](ROADMAP.md).
6. **First milestone.** Section 13 of the directive. Done on Linux and Windows, through both products: `scripts/demo.py`.
7. **Risks.** Listed in [ROADMAP.md](ROADMAP.md#risks-and-open-decisions).
