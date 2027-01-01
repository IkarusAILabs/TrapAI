# Decision log

All decided 2027-01-01. All can be reversed unless noted.

| # | Decision | Why | Revisit when |
|---|---|---|---|
| D-01 | Python 3.11+, standard library only | Matches SafeAI and HaltAI; small attack surface; easy to audit | Encryption at rest or a desktop UI needs a library |
| D-02 | Monorepo with four packages | Separate builds and releases, one set of contracts | Teams or release cycles really diverge |
| D-03 | Python package folders, not the directive's hyphenated ones | `deception-engine` cannot be imported in Python | Never |
| D-04 | File leases for attribution on Linux | Named 200 of 200 short-lived readers without root, against 0 of 200 | A privileged sensor exists |
| D-05 | Weaker sensor on macOS and Windows, clearly labelled | Honest limits are better than invented attribution | P2 |
| D-06 | Invented credential format | Vendor formats could trigger secret scanners or match real accounts. Cost: a little less tempting. | Research shows agents ignore it |
| D-07 | One evidence database and key per tenant | A query mistake cannot leak across tenants | Thousands of tenants |
| D-08 | HMAC chain over payload hashes | Content can be deleted on request while history stays verifiable | External anchoring is added |
| D-09 | Fixed, explainable weights; no AI classifier | The directive asks for correlation first | Labelled data exists |
| D-10 | Corporate control plane is a plain WSGI app | No framework needed for 12 routes; runs under any WSGI server | The API grows a lot |
| D-11 | SafeAI adapter reads JSON and does not import SafeAI | Keeps SafeAI optional | Never |
| D-12 | **Open:** licence | Sister projects are Apache-2.0, but TrapAI is meant to be commercial. Uploading to PyPI is blocked until decided. | Owner decides |
| D-13 | Refuse links by checking first on Windows | Windows has no atomic "do not follow links" flag in Python. A tiny race remains. | A native Windows helper exists |
