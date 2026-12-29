# ADR-0009: what the control plane may cost to read

Status: accepted - 2026-12-22. Replaces the consequences of [ADR-0001](0001-orchestrator-docker-compose-plus-pctl.md); its decision stands.

## Context
ADR-0001 chose Docker Compose and a control plane of our own over a panel, and weighed that against "about 1.9k lines of
Python" and no console. Both reasons are gone: `pctl/` is about 60,000 lines in 145 modules, a third of them comments and
docstrings, and Bridge is a console. An independent reassessment of 0.25.0 said so, and found that the modules had been cut
out of `pctl.py` by size: 24 of them reached each other in a circle through imports inside functions, and 51 took the
whole platform as a parameter.

The decision holds for reasons that are still true: desired state is in Git and signed, nothing of the control plane
listens on the network with root's rights, there is no database of its own to lose, and every app stays an ordinary
Compose file. What has to be stated again is the price, and what keeps it from growing.

## Decision
The budget is not a number of lines. It is what a person has to read to judge one change:

1. **No dependency.** The standard library only. This also bounds what a supply-chain attack can reach.
2. **A rule stands alone.** What decides (what is deployed, who may do what, how well backups are protected) is a function of
   facts in a module that imports nothing of the platform. Gathering the facts and acting on the result is its
   caller's. `decide.py` with `holds.py` is the pattern; `LEAVES` in `tests/unit/test_architecture.py` is the list, and a
   module leaves that list only by being split.
3. **The circle shrinks.** The largest group of modules that reach each other has a limit in the same test (`KNOT`), lowered
   when it gets smaller and never raised. A module that needs one function of another module's circle gets the value
   handed over, or both take it from a leaf.
4. **`pctl.py` shrinks** (`CEILING`), and nothing imports it back.
5. **A function is a step.** The longest function has a limit (`LONGEST`), lowered and never raised. What is long because it
   is an order of effects becomes one short function that names the steps in that order, and one for each step
   (`rollout.py`: a deploy); what is long because it covers many subjects becomes one for each subject (the doctor).
6. **What answers the network stays small and far from the engine.** The code Bridge's routes reach has its own limit
   (`tests/unit/test_arch_reach.py`), and none of it can start a container, write desired state or read a backup's key.

## Consequences
* A change that breaks one of these fails a test, with a sentence that says what to do instead.
* The next cuts: the services' content proofs (what `datastate` and the drills share), the pairing between `standby` and
  `fencing`. The proxy's configuration and the other subjects of `pctl.py` left it in 0.27 (docs/architecture.md).
* A new feature is weighed against this page before it is written. Features that a person can do well with a Compose file
  and a note in the documentation stay out.
