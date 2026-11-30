# MDP formalization

AutoSecAgent models an assessment as a finite-horizon Markov Decision Process

**M = (S, A, T, R, γ)**

This is a *formalization plus a heuristic policy*. The project **does not train a reinforcement-learning
agent**. The MDP adaptive policy keeps an online running estimate of each action type's value (a
bandit-style constant-step-size update). It is not a learned Q-function over states.

## S: states

The agent keeps a knowledge base **K_t** (everything observed so far). The state **s_t** is a compact view of
K_t (`app/agent/decision/state.py → KnowledgeBase.state()`):

| Component | Meaning |
|---|---|
| `url`, `depth` | current page and its crawl depth |
| `state_hash` | SHA-256 of (path, sorted form signatures, hash of the link-path set, auth flag) |
| `forms`, `inputs` | forms on the current page; testable inputs known overall |
| `authenticated` | auth heuristic (logout control present) |
| `visited_routes` / `discovered_routes` | exploration progress |
| `executed_actions` | action history size (exact history lives in K) |
| `last_status`, `last_deviation` | observed response characteristics |
| `known_findings` | number of findings so far |
| `coverage` | coverage metric (below) |

`state_hash` is used for **visited-state tracking** and **loop prevention**. Two visits to the same path,
with the same forms, links and auth status, count as the same state.

## A: actions

`A(s)` is generated from K_t (`app/agent/decision/actions.py`). Every action is safe by construction, and
the deterministic policy engine checks each one again before it runs.

| Action | Risk | Effect |
|---|---|---|
| `inspect_page` | low | navigate to the target root and observe |
| `follow_link` | low | navigate to an unvisited in-scope endpoint (depth ≤ max) |
| `inspect_headers` | low | security-header analysis of a visited page |
| `inspect_cookies` | low | Set-Cookie attribute analysis |
| `inspect_dom` | low | page source / comments / secrets / agent-directed text |
| `inspect_forms` | low | enumerate forms, static form checks; makes inputs testable |
| `passive_check` | low | transport, mixed content, error disclosure, directory listing |
| `inspect_robots` | low | robots.txt route hints (in-scope only) |
| `analyze_input` | low | benign reflection probe on one input (non-executing marker tag) |
| `validation_check` | medium | benign single-quote probe with baseline comparison |
| `access_check` | low | unauthenticated GET of an admin-like discovered route |
| `revisit_page` | low | independent re-fetch to verify findings |
| `role_login` | low | one sign-in per authorized test account (isolated context) |
| `role_access_check` | low | GET a resource linked only for the higher role as high, low and anonymous; compare |
| `stop` | low | end exploration |

The `passive` profile removes `analyze_input`, `validation_check`, `access_check` and the role actions. No action is `high`
risk. The policy engine rejects `high` regardless of profile.

## T: transitions

The transition function is the target application's own behaviour, so it is unknown and possibly stochastic.
T is not modelled explicitly. It is sampled by executing the action in the browser and observing s_{t+1}.

## R: reward

`app/agent/evaluation/reward.py`:

```
R(s,a) = ( w1·Novelty + w2·CoverageGain + w3·InformationGain + w4·VerifiedFinding
           − w5·ExecutionCost − w6·RiskPenalty ) / (w1 + w2 + w3 + w4)
```

| Component | Range | Definition |
|---|---|---|
| Novelty | [0,1] | 1 if the action reached a never-seen `state_hash`; 1/(1+visits) on revisits; 0 for non-navigation actions |
| CoverageGain | [0,1] | 5 × Δcoverage, clipped (a 0.2 jump saturates) |
| InformationGain | [0,1] | mean over element kinds (endpoints, forms, inputs, technologies, findings) of new/total. **An explainable approximation, not entropy.** |
| VerifiedFinding | [0,1] | Σ status weight of new findings (suspected 0.3, likely 0.6, verified 1.0) plus half-weight for upgrades, capped at 1 |
| ExecutionCost | [0,1] | latency / navigation timeout |
| RiskPenalty | {0, .5, 1} | low / medium / high |

Default weights: w = (0.25, 0.25, 0.20, 0.30, 0.10, 0.20). They can be configured per assessment
(`reward_weights`). Normalizing by the positive weights keeps R ≤ 1.

**Coverage** = mean of page coverage (visited ÷ discovered endpoints within depth), form coverage (probed
(field, probe) pairs ÷ 2·fields) and analysis coverage (passive analyses done ÷ 5·pages).

## γ: discount

The policies act greedily on one-step utility, which is equivalent to γ = 0 for the decision rule. The
horizon is bounded by the action, request and time budgets. Reported "total reward" is the undiscounted sum.

## Policies

* **Rule-based baseline**: a fixed priority order (page → headers → cookies → DOM → forms → passive →
  probes → robots → follow links breadth-first → access checks). No adaptation and no verification revisits.
* **MDP adaptive** (`MDPSelector`): weighted utility with ε-greedy exploration:

  ```
  U(s,a) = (Q(type(a)) + c·sqrt(ln N / (n_type + 1))) · φ(s,a) + w1·novelty(a) − w5·cost(a) − w6·risk(a)
  ```

  * `Q(type)` starts at optimistic priors and is updated online: `Q ← Q + α(r − Q)`, with α = 0.3.
  * The UCB term (c = 0.15) keeps action types that have not been tried much in play.
  * `φ(s,a) ∈ [0,1]` is a state feature: whether the observed page gives this action anything to work on
    (forms present, cookies set, a new security-header signature, comments or inline scripts, unverified
    findings on that page).
  * With probability ε (default 0.1, seeded RNG) a random non-stop candidate is chosen.
  * The policy stops when no candidate has positive utility.
* **LLM-assisted** (`LLMSelector`): the MDP ranks A(s), and the top 8 (plus `stop`) are sent to the LLM. The LLM
  must return a schema-valid JSON object whose `selected_action_id` is one of those IDs. Any failure (no key,
  auth error, rate limit after retries, timeout, malformed JSON, invented ID) falls back to the MDP choice.
  Such decisions are labelled `fallback`.

## Loop prevention and stopping

* Every action has a deterministic ID. Executed IDs are never proposed or approved again; verification
  revisits are capped at one per page.
* Stopping conditions: action budget, wall-clock timeout (pause time excluded), request budget, no approved
  candidates, a `stop` decision, user stop or cancel.
