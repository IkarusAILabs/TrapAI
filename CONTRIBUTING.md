# Contributing to TrapAI

Thank you for helping. TrapAI tells people which program touched a decoy, so a wrong name given with confidence is the worst mistake it can make. Most of the rules below follow from that.

## What TrapAI does, and what it does not claim

TrapAI places decoys, notices when a program touches one, and records the evidence. It does not see everything an agent does, does not prove bad intent, and does not block anything. So far it has only been measured by the project itself. See [What TrapAI cannot do](README.md#what-trapai-cannot-do).

## Ways to take part

| You are… | You could… |
|---|---|
| **A tester** | [Run a check on your computer](https://github.com/IkarusAILabs/TrapAI/issues/15). Everyday Windows PCs are needed most |
| **A developer** | Fix a bug, or pick something from the [roadmap](docs/ROADMAP.md). Ask first for anything large |
| **A security researcher** | Look for ways to avoid or fool a decoy, and challenge the [threat model](docs/THREAT_MODEL.md) |
| **An academic researcher** | [Review the benchmark](https://github.com/IkarusAILabs/TrapAI/issues/16), or design experiments with real agents |
| **A technical writer** | Improve a page or an alert that confused you |
| **A practitioner** | Tell us which everyday software touches decoys, and which alerts you would ignore |

| You want to… | Go to |
|---|---|
| Ask a technical question | [Discussions, Q&A](https://github.com/IkarusAILabs/TrapAI/discussions/categories/q-a) |
| Discuss a research idea | [Discussions, Ideas](https://github.com/IkarusAILabs/TrapAI/discussions/categories/ideas). Once it is concrete, use the *Research contribution* form |
| Report a bug | The [issue forms](https://github.com/IkarusAILabs/TrapAI/issues/new/choose) |
| Report a test or a reproduction | The *Independent evaluation result* form |
| Report a vulnerability | [SECURITY.md](SECURITY.md), never a public issue |

Test only on computers and accounts that you own or are allowed to use.

## Work on the code

You need Python 3.11 or newer. The core uses only the standard library.

```bash
git clone https://github.com/IkarusAILabs/TrapAI
cd TrapAI
pip install pytest "ruff>=0.17,<0.18"
ruff check .
python3 -m pytest
python3 scripts/demo.py
```

The tests of the dashboard's page need an installed browser and its driver, such as Chrome and `chromedriver`. Without one they are skipped, and GitHub runs them on your pull request.

The [architecture](docs/ARCHITECTURE.md), [interfaces](docs/INTERFACE_CONTRACTS.md) and [decisions](docs/DECISION_LOG.md) explain how the parts fit together.

## What a good change looks like

- **Facts and guesses stay apart.** If TrapAI cannot tell which program it was, it says so.
- **Nothing private is collected:** no prompts, file contents, command lines or argument values.
- **TrapAI never stops or blocks another program.**
- **The products stay separate.** `personal/` and `corporate/` use `core/` and never each other.
- **A claim needs a measurement.** If you change a number in the documentation, include how it was measured and on which system.
- One topic per pull request, with a test that fails without your change.

Sign off your commits with `git commit -s`, to confirm that you have the right to submit the work under the [Apache 2.0 License](LICENSE) ([Developer Certificate of Origin](https://developercertificate.org/)). You may use AI tools, but read and test everything yourself.

## Conduct and governance

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). TrapAI is part of the [Ikarus Open Research Community](https://github.com/IkarusAILabs/SafeAI/blob/main/docs/community/README.md), which has shared [governance rules](https://github.com/IkarusAILabs/SafeAI/blob/main/docs/community/GOVERNANCE.md) on credit, conflicts of interest and decisions.
