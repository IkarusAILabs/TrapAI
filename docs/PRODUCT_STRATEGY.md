# Product strategy

**Problem.** People and organisations give AI agents broad access and cannot see when an agent goes beyond what it was asked to do.

**Idea.** A decoy has no legitimate use, so touching one is a strong signal with little noise. Evidence comes from outside the agent, not from what the agent says.

| | Personal | Corporate |
|---|---|---|
| For | Individuals, developers, power users | Security and platform teams |
| Promise | Know when your AI crosses the line | Attributable evidence across many agents |
| Runs | On one computer, no account | Sensor nodes and a control plane |
| Language | Plain | Technical, with evidence and policy |
| Editions (later) | Free, Plus | Enterprise, MSSP |

**What is different**

- Names the program even when it exits at once, without administrator rights (Linux and Windows; [measured](../research/README.md)).
- Separates what was observed, what is inferred and what an analyst concluded.
- Compares behaviour with declared capabilities from SafeAI.

**What we do not claim.** Touching a decoy does not prove malicious intent. TrapAI sees only its decoys, not everything an agent does. An agent that recognises or never meets a decoy is not detected.

**Ecosystem.** SafeAI declares, TrapAI observes, HaltAI contains. TrapAI recommends and never acts by itself. OpenPulse is a later option.

**Not now.** Pricing, payments, subscriptions, cloud sync, automated containment.
