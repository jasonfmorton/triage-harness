import pytest

from triage_harness.sigma import SigmaError, evaluate, parse_rule

EV = [
    {"logsource": {"product": "windows", "category": "process_creation"}, "Image": "C:\\Windows\\System32\\WMIC.exe",
     "CommandLine": "wmic /node:SRV process call create calc", "ParentImage": "cmd.exe"},
    {"logsource": {"product": "windows", "category": "process_creation"}, "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
     "CommandLine": "wmic logicaldisk get size", "ParentImage": "cmd.exe"},
    {"logsource": {"product": "windows", "category": "network_connection"}, "Image": "C:\\x\\WMIC.exe", "CommandLine": "/node:"},
]


def rule(det: str, cond: str) -> str:
    return f"title: t\nlogsource: {{product: windows, category: process_creation}}\ndetection:\n{det}\n  condition: {cond}\n"


def test_case_insensitive_endswith_and_logsource():
    hits = evaluate(rule("  s:\n    Image|endswith: '\\wmic.exe'", "s"), EV)
    assert len(hits) == 2  # network event excluded by logsource


def test_all_modifier_and_not():
    r = rule("  s:\n    CommandLine|contains|all: ['/node:', 'process call create']\n  f:\n    ParentImage: 'explorer.exe'", "s and not f")
    assert len(evaluate(r, EV)) == 1


def test_one_of_pattern_and_parens():
    r = rule("  sel_a:\n    CommandLine|contains: logicaldisk\n  sel_b:\n    CommandLine|startswith: 'wmic /node'", "(1 of sel_*)")
    assert len(evaluate(r, EV)) == 2
    r2 = rule("  sel_a:\n    CommandLine|contains: wmic\n  sel_b:\n    CommandLine|re: 'node:\\w+'", "all of them")
    assert len(evaluate(r2, EV)) == 1


@pytest.mark.parametrize("bad", [
    "title: t\ndetection: {condition: s}\n",
    rule("  s:\n    Image|bogus: x", "s"),
    rule("  s:\n    Image: x", "s and missing"),
    rule("  s:\n    Image: x", "s and"),
    "not: [yaml",
])
def test_rejects_bad_rules(bad):
    with pytest.raises(SigmaError):
        parse_rule(bad)


def test_shipped_rules_parse():
    from triage_harness.tools.soc import World

    w = World()
    for text in w.rules.values():
        assert parse_rule(text).techniques
