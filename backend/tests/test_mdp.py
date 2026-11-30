from app.agent.decision.actions import Action, generate_candidates
from app.agent.decision.selector import MDPSelector, RuleBasedSelector
from app.agent.decision.state import FormInfo, KnowledgeBase, PageRecord
from app.agent.evaluation.reward import RewardWeights
from app.agent.execution.policy import PolicyEngine
from app.core.config import Settings
from app.core.scope import build_scope_policy

S = Settings(LAB_HOSTS="localhost,127.0.0.1", API_PORT=8700)
TARGET = "http://127.0.0.1:8090/"


def scope():
    return build_scope_policy(TARGET, "local_lab", settings=S)


def kb_with_page():
    kb = KnowledgeBase(target_url=TARGET, max_depth=2)
    kb.add_endpoint(TARGET, 0, "target")
    kb.endpoints[TARGET].visited = True
    dom = {"forms": [{"action": TARGET + "s", "method": "GET", "inputs": [{"name": "q", "type": "text"}]}],
           "links": [], "comments": ["x"], "inline_scripts": 0}
    kb.pages[TARGET] = PageRecord(TARGET, TARGET, 200, {"content-type": "text/html"}, ["sid=1"], "<html/>", dom, 0, "h0", False)
    kb.current_url = TARGET
    kb.add_endpoint(TARGET + "a", 1, "link")
    kb.add_endpoint(TARGET + "deep", 3, "link")
    kb.add_endpoint(TARGET + "admin", 1, "robots")
    return kb


def test_initial_candidates_and_state():
    kb = KnowledgeBase(target_url=TARGET, max_depth=2)
    c = generate_candidates(kb, "standard")
    assert [a.type for a in c] == ["inspect_page"]
    assert kb.state().state_hash == "initial"


def test_candidates_respect_depth_profile_and_history():
    kb = kb_with_page()
    types = {a.type for a in generate_candidates(kb, "standard")}
    assert {"inspect_headers", "follow_link", "access_check", "inspect_robots", "stop"} <= types
    urls = {a.target for a in generate_candidates(kb, "standard") if a.type == "follow_link"}
    assert TARGET + "deep" not in urls  # beyond max depth
    kb.forms["f"] = FormInfo("f", TARGET, TARGET + "s", "GET", [{"name": "q", "type": "text"}], ["q"], inspected=True)
    passive = {a.type for a in generate_candidates(kb, "passive")}
    assert "analyze_input" not in passive and "validation_check" not in passive
    a = Action("inspect_headers", TARGET)
    kb.executed[a.id] += 1
    assert a.id not in {x.id for x in generate_candidates(kb, "standard")}  # loop prevention


def test_policy_engine_rejections():
    kb = kb_with_page()
    kb.forms["f"] = FormInfo("f", TARGET, TARGET + "s", "GET", [{"name": "q", "type": "text"}], ["q"], inspected=True)
    pol = PolicyEngine(scope(), "passive", max_depth=2)
    assert not pol.validate(Action("validation_check", "f", {"field": "q"}), kb, 10).approved
    pol = PolicyEngine(scope(), "standard", max_depth=2)
    assert pol.validate(Action("validation_check", "f", {"field": "q"}), kb, 10).approved
    assert not pol.validate(Action("validation_check", "f", {"field": "nope"}), kb, 10).approved
    assert not pol.validate(Action("follow_link", "https://example.com/", {"depth": 1}), kb, 10).approved
    assert not pol.validate(Action("follow_link", TARGET + "deep", {"depth": 3}), kb, 10).approved
    assert not pol.validate(Action("inspect_headers", TARGET), kb, 0).approved
    v = Action("inspect_headers", TARGET)
    kb.executed[v.id] += 1
    assert "Duplicate" in pol.validate(v, kb, 10).reason


def test_unknown_action_type_rejected():
    kb = kb_with_page()
    pol = PolicyEngine(scope(), "standard", max_depth=2)
    a = Action("inspect_headers", TARGET)
    a.type = "execute_shell"  # simulate a malicious proposal
    assert not pol.validate(a, kb, 10).approved


def test_mdp_selector_deterministic_and_adaptive():
    kb = kb_with_page()
    cands = generate_candidates(kb, "standard")
    s1 = MDPSelector(RewardWeights(), epsilon=0.2, seed=42)
    s2 = MDPSelector(RewardWeights(), epsilon=0.2, seed=42)
    seq1 = [s1.select(kb.state(), kb, cands).action.id for _ in range(5)]
    seq2 = [s2.select(kb.state(), kb, cands).action.id for _ in range(5)]
    assert seq1 == seq2  # seeded => reproducible
    s = MDPSelector(RewardWeights(), epsilon=0.0)
    q0 = s.q["follow_link"]
    s.update("follow_link", -1.0)
    assert s.q["follow_link"] < q0
    frozen = MDPSelector(RewardWeights(), epsilon=0.0, adaptive=False)
    frozen.update("follow_link", -1.0)
    assert frozen.q["follow_link"] == q0


def test_feature_gain_deprioritizes_formless_inspection():
    kb = kb_with_page()
    kb.pages[TARGET].dom["forms"] = []
    s = MDPSelector(RewardWeights(), epsilon=0.0)
    assert s.expected_gain(Action("inspect_forms", TARGET), kb) < 0.1


def test_rule_based_fixed_order():
    kb = kb_with_page()
    d = RuleBasedSelector().select(kb.state(), kb, generate_candidates(kb, "standard"))
    assert d.action.type == "inspect_headers" and d.source == "rule_based"
