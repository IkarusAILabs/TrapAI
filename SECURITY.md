# Security policy

**Please do not open a public issue for a security problem.** Write to **info@ikaruslabs.net** with the subject "TrapAI security". Include:

- the commit (`git rev-parse --short HEAD`), operating system and Python version;
- what an attacker could do;
- how to reproduce it, with invented data only.

We will reply to you and agree a disclosure date with you. Reporters are credited if they wish.

## In scope

- Evidence that can be forged or changed without TrapAI noticing.
- An alert that names the wrong program with high confidence.
- TrapAI collecting, storing or sending something that the [security and privacy model](docs/SECURITY_MODEL.md) says it does not.
- Access across tenants, or a way past the roles, in TrapAI Corporate.
- A decoy that overwrites or exposes real data.

## Already documented

These are known limits, not new findings. Ideas for improving them are welcome in public:

- a program under your own account can stop TrapAI or delete its history;
- agents are recognised by name, and a name can be imitated;
- an agent can recognise a decoy and avoid it;
- the history is not encrypted.

The [threat model](docs/THREAT_MODEL.md) has the full list. Attackers with kernel or administrator rights are out of scope.

TrapAI is at an early stage (0.1.0). Only the current `main` branch receives fixes.
