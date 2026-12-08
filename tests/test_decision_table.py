from __future__ import annotations

import json
import os
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import pytest

from lapis_mata.core import (
    MAX_INPUT_BYTES,
    MAX_JSON_DEPTH,
    MAX_OUTPUT_CHARS,
    DecisionTableError,
    generate_test_cases,
    load_decision_table_file,
    load_pytest_cases,
    parse_decision_table_json,
    to_pytest_params,
    validate_decision_table,
    validate_decision_table_spec,
)
from lapis_mata.core.decision_table import _matches_discrete_rule
from lapis_mata.core.decision_table_schema import (
    MAX_ENUM_VALUES,
    MAX_IN_LIST_ITEMS,
    MAX_PREDICATE_NODES,
    MAX_RULES,
    MAX_VARIABLES,
    format_exact_value,
)


def _dump(payload: dict[str, object]) -> str:
    return json.dumps(payload, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 1. Pure discrete (Cartesian product) & first_match semantics
# ---------------------------------------------------------------------------


def test_pure_discrete_exclusive_pass_and_full_cartesian_cases() -> None:
    spec = parse_decision_table_json(
        _dump(
            {
                "name": "support_routing",
                "match_policy": "exclusive",
                "variables": {
                    "is_vip": {"type": "bool"},
                    "tier": {"type": "enum", "values": ["free", "pro"]},
                },
                "rules": [
                    {
                        "id": "R_VIP",
                        "when": {"is_vip": {"eq": True}},
                        "then": {"queue": "priority"},
                    },
                    {
                        "id": "R_PRO",
                        "when": {"is_vip": {"eq": False}, "tier": {"eq": "pro"}},
                        "then": {"queue": "standard"},
                    },
                    {
                        "id": "R_FREE",
                        "when": {"is_vip": {"eq": False}, "tier": {"eq": "free"}},
                        "then": {"queue": "community"},
                    },
                ],
            }
        )
    )

    report = validate_decision_table_spec(spec)
    assert report.passed is True
    assert report.engine == "cartesian"
    assert report.gaps == ()
    assert report.contradictions == ()
    assert report.redundant_overlaps == ()
    assert report.shadowed_rules == ()
    assert report.unsatisfiable_rules == ()

    cases = generate_test_cases(spec, prevalidated_report=report)
    assert len(cases) == 4  # 2 bools x 2 enums
    argnames, argvalues, ids = to_pytest_params(spec, cases)
    assert argnames == ["is_vip", "tier", "expected"]
    assert len(argvalues) == 4
    assert len(ids) == 4


def test_exclusive_detects_gaps_contradictions_redundant_overlaps_and_unsat() -> None:
    spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {
                    "flag": {"type": "bool"},
                    "tier": {"type": "enum", "values": ["a", "b", "c"]},
                },
                "rules": [
                    # Contradiction with R2 on (True, "a"): int 1 vs bool True
                    {
                        "id": "R1",
                        "when": {"flag": {"eq": True}, "tier": {"eq": "a"}},
                        "then": {"val": 1},
                    },
                    {
                        "id": "R2",
                        "when": {"flag": {"eq": True}, "tier": {"in": ["a", "b"]}},
                        "then": {"val": True},
                    },
                    # Redundant overlap with R4 on (False, "a"): identical output
                    {
                        "id": "R3",
                        "when": {"flag": {"eq": False}, "tier": {"eq": "a"}},
                        "then": {"val": "same"},
                    },
                    {
                        "id": "R4",
                        "when": {"flag": {"eq": False}, "tier": {"in": ["a", "b"]}},
                        "then": {"val": "same"},
                    },
                    # Unsatisfiable rule
                    {
                        "id": "R_UNSAT",
                        "when": {"flag": {"eq": True, "ne": True}},
                        "then": {"val": "never"},
                    },
                ],
            }
        )
    )

    report = validate_decision_table_spec(spec)
    assert report.passed is False
    assert report.engine == "cartesian"
    assert report.unsatisfiable_rules == ("R_UNSAT",)
    # tier=="c" for both True and False are uncovered gaps.
    assert len(report.gaps) == 2
    assert all(g["tier"] == "c" for g in report.gaps)
    assert [(f.rule_a, f.rule_b) for f in report.contradictions] == [("R1", "R2")]
    assert [(f.rule_a, f.rule_b) for f in report.redundant_overlaps] == [("R3", "R4")]

    with pytest.raises(DecisionTableError, match="failed validation"):
        generate_test_cases(spec, prevalidated_report=report)


def test_first_match_allows_partial_overlap_and_flags_shadowed_rule() -> None:
    pass_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "first_match",
                "variables": {
                    "is_admin": {"type": "bool"},
                    "tier": {"type": "enum", "values": ["free", "pro"]},
                },
                "rules": [
                    {"id": "R_ADMIN", "when": {"is_admin": {"eq": True}}, "then": "allow"},
                    {"id": "R_PRO", "when": {"tier": {"eq": "pro"}}, "then": "allow_limited"},
                    {"id": "R_FALLBACK", "when": {}, "then": "deny"},
                ],
            }
        )
    )
    pass_report = validate_decision_table_spec(pass_spec)
    assert pass_report.passed is True
    assert pass_report.shadowed_rules == ()

    shadow_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "first_match",
                "variables": {
                    "is_admin": {"type": "bool"},
                    "tier": {"type": "enum", "values": ["free", "pro"]},
                },
                "rules": [
                    {"id": "R_ALL", "when": {}, "then": "catch_all"},
                    {"id": "R_DEAD", "when": {"tier": {"eq": "pro"}}, "then": "unreachable"},
                ],
            }
        )
    )
    shadow_report = validate_decision_table_spec(shadow_spec)
    assert shadow_report.passed is False
    assert shadow_report.shadowed_rules == ("R_DEAD",)


# ---------------------------------------------------------------------------
# 2. Differential testing: Cartesian engine vs Z3 engine exact agreement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        # 1. Clean exclusive PASS
        {
            "match_policy": "exclusive",
            "variables": {
                "a": {"type": "bool"},
                "b": {"type": "enum", "values": ["x", "y"]},
            },
            "rules": [
                {"id": "R1", "when": {"a": {"eq": True}}, "then": 1},
                {"id": "R2", "when": {"a": {"eq": False}, "b": {"eq": "x"}}, "then": 2},
                {"id": "R3", "when": {"a": {"eq": False}, "b": {"eq": "y"}}, "then": 3},
            ],
        },
        # 2. Gaps + contradiction + redundant overlap + unsat
        {
            "match_policy": "exclusive",
            "variables": {
                "a": {"type": "bool"},
                "b": {"type": "enum", "values": ["x", "y", "z"]},
            },
            "rules": [
                {"id": "R1", "when": {"a": {"eq": True}, "b": {"in": ["x", "y"]}}, "then": "p"},
                {"id": "R2", "when": {"a": {"eq": True}, "b": {"eq": "y"}}, "then": "q"},
                {"id": "R3", "when": {"a": {"eq": False}, "b": {"eq": "x"}}, "then": "r"},
                {"id": "R4", "when": {"a": {"eq": False}, "b": {"in": ["x", "y"]}}, "then": "r"},
                {"id": "R5", "when": {"b": {"eq": "x", "ne": "x"}}, "then": "dead"},
            ],
        },
        # 3. first_match with partial overlap PASS
        {
            "match_policy": "first_match",
            "variables": {
                "a": {"type": "bool"},
                "b": {"type": "enum", "values": ["x", "y", "z"]},
            },
            "rules": [
                {"id": "R1", "when": {"a": {"eq": True}}, "then": "t"},
                {"id": "R2", "when": {"b": {"not_in": ["z"]}}, "then": "xy"},
                {"id": "R3", "when": {}, "then": "default"},
            ],
        },
        # 4. first_match with shadowed + unsat + gap
        {
            "match_policy": "first_match",
            "variables": {
                "a": {"type": "bool"},
                "b": {"type": "enum", "values": ["x", "y", "z"]},
            },
            "rules": [
                {"id": "R1", "when": {"b": {"in": ["x", "y"]}}, "then": "first"},
                {"id": "R2", "when": {"a": {"eq": True}, "b": {"eq": "x"}}, "then": "shadowed"},
                {"id": "R3", "when": {"a": {"eq": True, "ne": True}}, "then": "unsat"},
            ],
        },
    ],
)
def test_cartesian_and_z3_engines_agree_identically(payload: dict[str, object]) -> None:
    spec = parse_decision_table_json(_dump(payload))
    cart = validate_decision_table_spec(spec, engine="cartesian")
    smt = validate_decision_table_spec(spec, engine="z3")

    assert cart.engine == "cartesian"
    assert smt.engine == "z3"
    assert cart.passed == smt.passed
    assert cart.unsatisfiable_rules == smt.unsatisfiable_rules
    assert cart.shadowed_rules == smt.shadowed_rules
    assert bool(cart.gaps) == bool(smt.gaps)
    assert len(cart.gaps) == len(smt.gaps)
    assert {(f.rule_a, f.rule_b) for f in cart.contradictions} == {
        (f.rule_a, f.rule_b) for f in smt.contradictions
    }
    assert {(f.rule_a, f.rule_b) for f in cart.redundant_overlaps} == {
        (f.rule_a, f.rule_b) for f in smt.redundant_overlaps
    }
    # Verify every Z3-generated gap counterexample truly matches zero rules,
    # and every contradiction/overlap example matches both cited rules.
    rules_by_id = {rule.rule_id: rule for rule in spec.rules}
    for gap in smt.gaps:
        assert not any(_matches_discrete_rule(rule, gap) for rule in spec.rules)
    for finding in (*smt.contradictions, *smt.redundant_overlaps):
        assert _matches_discrete_rule(rules_by_id[finding.rule_a], finding.example_input)
        assert _matches_discrete_rule(rules_by_id[finding.rule_b], finding.example_input)


# ---------------------------------------------------------------------------
# 3. Numeric (Int / Real) & mixed domains via Z3 + boundary test generation
# ---------------------------------------------------------------------------


def test_z3_int_and_mixed_domain_gap_and_contradiction_detection() -> None:
    # Gap at age == 18 (< 18 and > 18) and contradiction at age == 65 (<= 65 and >= 65).
    bad_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {
                    "age": {"type": "int", "min": 0, "max": 120},
                    "member": {"type": "bool"},
                },
                "rules": [
                    {"id": "R_YOUTH", "when": {"age": {"lt": 18}}, "then": "youth"},
                    {"id": "R_ADULT", "when": {"age": {"gt": 18, "lte": 65}}, "then": "adult"},
                    {"id": "R_SENIOR", "when": {"age": {"gte": 65}}, "then": "senior"},
                ],
            }
        )
    )
    report = validate_decision_table_spec(bad_spec)
    assert report.passed is False
    assert report.engine == "z3"
    assert len(report.gaps) == 2  # (age=18, member=False/True)
    assert all(g["age"] == 18 for g in report.gaps)
    assert [(f.rule_a, f.rule_b) for f in report.contradictions] == [("R_ADULT", "R_SENIOR")]
    assert report.contradictions[0].example_input["age"] == 65


def test_z3_real_open_closed_intervals_and_exact_rational_formatting() -> None:
    # Open gap at exact point score == 0.5
    gap_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {
                    "score": {
                        "type": "real",
                        "min": 0,
                        "max": 1,
                        "min_inclusive": True,
                        "max_inclusive": True,
                    }
                },
                "rules": [
                    {"id": "R_LOW", "when": {"score": {"lt": 0.5}}, "then": "low"},
                    {"id": "R_HIGH", "when": {"score": {"gt": 0.5}}, "then": "high"},
                ],
            }
        )
    )
    gap_report = validate_decision_table_spec(gap_spec)
    assert gap_report.passed is False
    assert gap_report.gaps == ({"score": Fraction(1, 2)},)

    # Repeating rational formatting check (never rounded to float).
    assert format_exact_value(Fraction(1, 3)) == "1/3"
    assert format_exact_value(Fraction(1, 2)) == "0.5"
    assert format_exact_value(Fraction(3, 1)) == 3

    # Complete real + enum partition with deterministic boundary case generation.
    clean_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {
                    "score": {"type": "real", "min": 0, "max": 100},
                    "tier": {"type": "enum", "values": ["free", "pro"]},
                },
                "rules": [
                    {
                        "id": "R_FAIL",
                        "when": {"score": {"lt": 60}},
                        "then": {"grade": "F", "bonus": 0.0},
                    },
                    {
                        "id": "R_PASS_FREE",
                        "when": {"score": {"gte": 60}, "tier": {"eq": "free"}},
                        "then": {"grade": "P", "bonus": 0.05},
                    },
                    {
                        "id": "R_PASS_PRO",
                        "when": {"score": {"gte": 60}, "tier": {"eq": "pro"}},
                        "then": {"grade": "P", "bonus": 0.15},
                    },
                ],
            }
        )
    )
    clean_report = validate_decision_table_spec(clean_spec)
    assert clean_report.passed is True
    assert clean_report.engine == "z3"

    cases_run1 = generate_test_cases(clean_spec, prevalidated_report=clean_report)
    cases_run2 = generate_test_cases(clean_spec, prevalidated_report=clean_report)
    assert cases_run1 == cases_run2  # deterministic across runs
    # Every rule has at least one case and boundary points (0, 60, 100) are exercised.
    covered_rules = {c.rule_id for c in cases_run1}
    assert covered_rules == {"R_FAIL", "R_PASS_FREE", "R_PASS_PRO"}
    scores = {c.inputs["score"] for c in cases_run1}
    assert Fraction(0, 1) in scores
    assert Fraction(60, 1) in scores
    assert Fraction(100, 1) in scores
    # Decimal output inside `then` is preserved without float conversion.
    pro_cases = [c for c in cases_run1 if c.rule_id == "R_PASS_PRO"]
    assert pro_cases[0].expected == {"grade": "P", "bonus": Decimal("0.15")}


def test_large_discrete_domain_auto_falls_back_to_z3() -> None:
    # 2^14 = 16,384 > MAX_CARTESIAN_SIZE (10,000) -> automatic Z3 engine fallback.
    variables: dict[str, object] = {f"b{i}": {"type": "bool"} for i in range(14)}
    spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": variables,
                "rules": [
                    {"id": "R_T", "when": {"b0": {"eq": True}}, "then": "yes"},
                    {"id": "R_F", "when": {"b0": {"eq": False}}, "then": "no"},
                ],
            }
        )
    )
    report = validate_decision_table_spec(spec)
    assert report.passed is True
    assert report.engine == "z3"


def test_load_pytest_cases_direct_integration(tmp_path: Path) -> None:
    spec_file = tmp_path / "pricing.json"
    spec_file.write_text(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {
                    "age": {"type": "int", "min": 0, "max": 120},
                },
                "rules": [
                    {"id": "CHILD", "when": {"age": {"lt": 13}}, "then": 500},
                    {"id": "ADULT", "when": {"age": {"gte": 13, "lt": 65}}, "then": 1000},
                    {"id": "SENIOR", "when": {"age": {"gte": 65}}, "then": 700},
                ],
            }
        ),
        encoding="utf-8",
    )

    argnames, argvalues, ids = load_pytest_cases(spec_file)
    assert argnames == ["age", "expected"]
    assert len(argvalues) == len(ids) >= 3

    def _pricing_impl(age: int) -> int:
        if age < 13:
            return 500
        if age < 65:
            return 1000
        return 700

    for row in argvalues:
        age_val, expected_val = row
        assert isinstance(age_val, int)
        assert _pricing_impl(age_val) == expected_val


# ---------------------------------------------------------------------------
# 4. Safety boundaries: JSON numeric strictness, DoS caps, path security
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_json", "expected_substr"),
    [
        (
            '{"variables":{"x":{"type":"real","min":0,"max":NaN}},"rules":[]}',
            "Non-finite JSON numeric constant",
        ),
        (
            '{"variables":{"x":{"type":"real","min":0,"max":Infinity}},"rules":[]}',
            "Non-finite JSON numeric constant",
        ),
        (
            '{"variables":{"x":{"type":"real","min":0,"max":1e1000}},"rules":[]}',
            "exponent exceeds",
        ),
        (
            '{"variables":{"x":{"type":"real","min":0,"max":1e-400}},"rules":[]}',
            "exponent exceeds",
        ),
        (
            '{"variables":{"x":{"type":"int","min":0,"max":100000000000000000000}},"rules":[]}',
            "maximum absolute bound",
        ),
        (
            '{"variables":{"x":{"type":"bool"},"x":{"type":"bool"}},"rules":[]}',
            "Duplicate JSON object key",
        ),
        (
            '{"variables":{"x":{"type":"int","min":true,"max":5}},"rules":[]}',
            "must be an integer",
        ),
        (
            '{"variables":{"x":{"type":"int","min":0,"max":1.5}},"rules":[]}',
            "must be an integer",
        ),
        (
            '{"variables":{"x":{"type":"int","min":0}},"rules":[]}',
            "requires bounded `min` and `max`",
        ),
        (
            '{"variables":{"x":{"type":"enum","values":["a"]}},'
            '"rules":[{"id":"R1","when":{"x":{"eq":"typo"}},"then":1}]}',
            "is not in domain of enum",
        ),
        (
            '{"variables":{"x":{"type":"bool"}},'
            '"rules":[{"id":"R1","when":{"unknown_var":{"eq":true}},"then":1}]}',
            "undeclared variable",
        ),
        (
            '{"variables":{"x":{"type":"bool"}},"extra":1,'
            '"rules":[{"id":"R1","when":{},"then":1}]}',
            "Unknown top-level keys",
        ),
    ],
)
def test_strict_schema_rejects_invalid_and_overflow_inputs(
    raw_json: str,
    expected_substr: str,
) -> None:
    out = validate_decision_table(table_json=raw_json)
    assert out.startswith("ERROR:")
    assert expected_substr in out
    assert "Next step:" in out


def test_dos_caps_size_depth_counts_and_findings_truncation() -> None:
    # 1. Input byte size limit (> 256 KB)
    oversized = '{"a":"' + ("x" * (MAX_INPUT_BYTES + 64)) + '"}'
    out_size = validate_decision_table(table_json=oversized)
    assert out_size.startswith("ERROR:")
    assert "exceeds limit" in out_size

    # 2. Nesting depth limit (> 16)
    nested: object = 1
    for _ in range(MAX_JSON_DEPTH + 2):
        nested = {"k": nested}
    out_depth = validate_decision_table(
        table_json=_dump(
            {
                "variables": {"x": {"type": "bool"}},
                "rules": [{"id": "R1", "when": {}, "then": nested}],
            }
        )
    )
    assert out_depth.startswith("ERROR:")
    assert "nesting depth" in out_depth

    # 3. Variable count limit (> 32)
    too_many_vars = {f"v{i}": {"type": "bool"} for i in range(MAX_VARIABLES + 1)}
    out_vars = validate_decision_table(
        table_json=_dump(
            {
                "variables": too_many_vars,
                "rules": [{"id": "R1", "when": {}, "then": 1}],
            }
        )
    )
    assert out_vars.startswith("ERROR:")
    assert "Variable count" in out_vars

    # 4. Rule count limit (> 256)
    too_many_rules = [{"id": f"R{i}", "when": {}, "then": i} for i in range(MAX_RULES + 1)]
    out_rules = validate_decision_table(
        table_json=_dump(
            {
                "variables": {"x": {"type": "bool"}},
                "rules": too_many_rules,
            }
        )
    )
    assert out_rules.startswith("ERROR:")
    assert "Rule count" in out_rules

    # 5. Findings count truncation (> 20 gaps)
    many_gaps_spec = parse_decision_table_json(
        _dump(
            {
                "variables": {"x": {"type": "int", "min": 0, "max": 100}},
                "rules": [{"id": "R1", "when": {"x": {"eq": 0}}, "then": "zero"}],
            }
        )
    )
    report = validate_decision_table_spec(many_gaps_spec, max_findings=5)
    assert report.passed is False
    assert len(report.gaps) == 5
    assert report.gaps_truncated is True

    # 6. Output truncation and secret redaction bound (<= MAX_OUTPUT_CHARS)
    secret_token = "ghp_secretTokenValue1234567890"
    long_desc = "A" * (MAX_OUTPUT_CHARS * 2)
    out_bounded = validate_decision_table(
        table_json=_dump(
            {
                "name": secret_token,
                "variables": {"x": {"type": "bool"}},
                "rules": [{"id": "R1", "when": {}, "then": long_desc}],
            }
        )
    )
    assert len(out_bounded) <= MAX_OUTPUT_CHARS
    assert secret_token not in out_bounded
    assert "[REDACTED]" in out_bounded


def test_exclusive_input_validation_and_timeout_bounds() -> None:
    both = validate_decision_table(table_json="{}", table_path="spec.json", cwd=".")
    assert both.startswith("ERROR:")
    assert "Both `table_json` and `table_path`" in both

    both_empty_str = validate_decision_table(table_json="   ", table_path="spec.json", cwd=".")
    assert both_empty_str.startswith("ERROR:")
    assert "Both `table_json` and `table_path`" in both_empty_str

    neither = validate_decision_table()
    assert neither.startswith("ERROR:")
    assert "Neither `table_json` nor `table_path`" in neither

    missing_cwd = validate_decision_table(table_path="spec.json")
    assert missing_cwd.startswith("ERROR:")
    assert "`cwd` is required" in missing_cwd

    bad_timeout = validate_decision_table(
        table_json='{"variables":{"x":{"type":"bool"}},"rules":[{"id":"R1","when":{},"then":1}]}',
        solver_timeout_ms=999_999,
    )
    assert bad_timeout.startswith("ERROR:")
    assert "`solver_timeout_ms`" in bad_timeout


def test_file_path_security_boundaries(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    outside = tmp_path / "outside.json"
    valid_payload = _dump(
        {
            "variables": {"x": {"type": "bool"}},
            "rules": [{"id": "R1", "when": {}, "then": "ok"}],
        }
    )
    outside.write_text(valid_payload, encoding="utf-8")

    # Valid file inside workspace succeeds.
    good_file = workspace / "specs" / "valid.json"
    good_file.parent.mkdir(parents=True)
    good_file.write_text(valid_payload, encoding="utf-8")
    ok_out = validate_decision_table(table_path="specs/valid.json", cwd=str(workspace))
    assert ok_out.startswith("Status: PASS")

    # Traversal outside cwd rejected.
    esc_out = validate_decision_table(table_path="../outside.json", cwd=str(workspace))
    assert esc_out.startswith("ERROR:")
    assert "Path traversal" in esc_out

    # Absolute path rejected.
    abs_out = validate_decision_table(table_path=str(good_file), cwd=str(workspace))
    assert abs_out.startswith("ERROR:")
    assert "workspace-relative" in abs_out

    # .git metadata path rejected.
    git_dir = workspace / ".git"
    git_dir.mkdir()
    (git_dir / "leak.json").write_text(valid_payload, encoding="utf-8")
    git_out = validate_decision_table(table_path=".git/leak.json", cwd=str(workspace))
    assert git_out.startswith("ERROR:")
    assert ".git" in git_out

    # Non-.json extension rejected.
    (workspace / "table.yaml").write_text(valid_payload, encoding="utf-8")
    ext_out = validate_decision_table(table_path="table.yaml", cwd=str(workspace))
    assert ext_out.startswith("ERROR:")
    assert ".json" in ext_out

    # Secret filenames rejected.
    for secret_name in ("app_secret.json", "gcp_credentials.json", "api_token.json"):
        (workspace / secret_name).write_text(valid_payload, encoding="utf-8")
        sec_out = validate_decision_table(table_path=secret_name, cwd=str(workspace))
        assert sec_out.startswith("ERROR:")
        assert "secret file" in sec_out

    # Symlink file (even targeting an in-workspace file) rejected.
    sym_file = workspace / "sym.json"
    sym_file.symlink_to(good_file)
    sym_out = validate_decision_table(table_path="sym.json", cwd=str(workspace))
    assert sym_out.startswith("ERROR:")
    assert "Symlinks are forbidden" in sym_out

    # Symlink parent directory escaping workspace rejected.
    sym_dir = workspace / "linked_dir"
    sym_dir.symlink_to(tmp_path)
    sym_dir_out = validate_decision_table(table_path="linked_dir/outside.json", cwd=str(workspace))
    assert sym_dir_out.startswith("ERROR:")
    assert "Symlinks are forbidden" in sym_dir_out

    # Special file (FIFO) rejected without blocking.
    fifo_path = workspace / "pipe.json"
    os.mkfifo(fifo_path)
    fifo_out = validate_decision_table(table_path="pipe.json", cwd=str(workspace))
    assert fifo_out.startswith("ERROR:")
    assert "regular file" in fifo_out

    # Oversized file (> 256 KB) rejected before loading full content.
    big_file = workspace / "big.json"
    big_file.write_bytes(b" " * (MAX_INPUT_BYTES + 10))
    big_out = validate_decision_table(table_path="big.json", cwd=str(workspace))
    assert big_out.startswith("ERROR:")
    assert "exceeds limit" in big_out

    # Direct Python API also enforces boundaries.
    with pytest.raises(DecisionTableError, match="Symlinks are forbidden"):
        load_decision_table_file(workspace, "sym.json")


def test_z3_total_budget_timeout_returns_actionable_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import lapis_mata.core.decision_table_z3 as z3_mod

    raw_json = _dump(
        {
            "variables": {"x": {"type": "int", "min": 0, "max": 10}},
            "rules": [{"id": "R1", "when": {}, "then": "ok"}],
        }
    )
    spec = parse_decision_table_json(raw_json)

    # Saturating local clock mock (never exhausts with StopIteration and leaves global time intact).
    calls = 0

    def _saturated_clock() -> float:
        nonlocal calls
        calls += 1
        return 100.0 if calls == 1 else 200.0

    monkeypatch.setattr(z3_mod, "_now_monotonic", _saturated_clock)

    with pytest.raises(DecisionTableError, match="exceeded total time budget"):
        validate_decision_table_spec(spec, engine="z3", total_timeout_ms=10)

    calls = 0
    out = validate_decision_table(table_json=raw_json, solver_timeout_ms=10)
    assert out.startswith("ERROR:")
    assert "exceeded total time budget" in out
    assert "Next step:" in out


def test_z3_unknown_result_fails_closed_to_actionable_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import z3

    raw_json = _dump(
        {
            "variables": {"x": {"type": "int", "min": 0, "max": 10}},
            "rules": [{"id": "R1", "when": {}, "then": "ok"}],
        }
    )
    spec = parse_decision_table_json(raw_json)

    def _fake_check(self: z3.Solver, *assumptions: z3.BoolRef) -> z3.CheckSatResult:
        return z3.unknown

    def _fake_reason(self: z3.Solver) -> str:
        return "timeout"

    monkeypatch.setattr(z3.Solver, "check", _fake_check)
    monkeypatch.setattr(z3.Solver, "reason_unknown", _fake_reason)

    with pytest.raises(DecisionTableError, match=r"returned `unknown` \(timeout\)"):
        validate_decision_table_spec(spec, engine="z3")

    out = validate_decision_table(table_json=raw_json)
    assert out.startswith("ERROR:")
    assert "unknown" in out
    assert "timeout" in out
    assert "Next step:" in out


def test_open_interval_domains_and_empty_domain_rejection() -> None:
    # Open integer domain (0, 3) has effective domain {1, 2}; 0 and 3 must not be reported as gaps.
    open_int_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {
                    "x": {
                        "type": "int",
                        "min": 0,
                        "max": 3,
                        "min_inclusive": False,
                        "max_inclusive": False,
                    }
                },
                "rules": [
                    {"id": "R1", "when": {"x": {"eq": 1}}, "then": "one"},
                    {"id": "R2", "when": {"x": {"eq": 2}}, "then": "two"},
                ],
            }
        )
    )
    assert validate_decision_table_spec(open_int_spec).passed is True

    # Open real domain (0, 1): 0 and 1 are excluded from the domain.
    open_real_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {
                    "r": {
                        "type": "real",
                        "min": 0,
                        "max": 1,
                        "min_inclusive": False,
                        "max_inclusive": False,
                    }
                },
                "rules": [
                    {"id": "R_LOW", "when": {"r": {"lt": 0.5}}, "then": "low"},
                    {"id": "R_HIGH", "when": {"r": {"gte": 0.5}}, "then": "high"},
                ],
            }
        )
    )
    assert validate_decision_table_spec(open_real_spec).passed is True

    # Empty open integer domain (0, 1) rejected.
    empty_int = validate_decision_table(
        table_json=_dump(
            {
                "variables": {
                    "x": {
                        "type": "int",
                        "min": 0,
                        "max": 1,
                        "min_inclusive": False,
                        "max_inclusive": False,
                    }
                },
                "rules": [{"id": "R1", "when": {}, "then": 1}],
            }
        )
    )
    assert empty_int.startswith("ERROR:")
    assert "domain is empty" in empty_int

    # Empty half-open real domain (1, 1] rejected.
    empty_real = validate_decision_table(
        table_json=_dump(
            {
                "variables": {
                    "r": {
                        "type": "real",
                        "min": 1,
                        "max": 1,
                        "min_inclusive": False,
                        "max_inclusive": True,
                    }
                },
                "rules": [{"id": "R1", "when": {}, "then": 1}],
            }
        )
    )
    assert empty_real.startswith("ERROR:")
    assert "domain is empty" in empty_real


def test_numeric_ne_in_not_in_predicates() -> None:
    # Int: `in` + `not_in` full partition PASS, and `ne` single-point gap detection.
    int_pass = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {"n": {"type": "int", "min": 1, "max": 5}},
                "rules": [
                    {"id": "R_ODD", "when": {"n": {"in": [1, 3, 5]}}, "then": "odd"},
                    {"id": "R_EVEN", "when": {"n": {"not_in": [1, 3, 5]}}, "then": "even"},
                ],
            }
        )
    )
    assert validate_decision_table_spec(int_pass).passed is True

    int_ne_gap = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {"n": {"type": "int", "min": 1, "max": 3}},
                "rules": [{"id": "R_NOT2", "when": {"n": {"ne": 2}}, "then": "other"}],
            }
        )
    )
    int_gap_report = validate_decision_table_spec(int_ne_gap)
    assert int_gap_report.passed is False
    assert int_gap_report.gaps == ({"n": 2},)

    # Real: `in` + `not_in` full partition PASS, and `ne` single-point gap detection.
    real_pass = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {"r": {"type": "real", "min": 0, "max": 1}},
                "rules": [
                    {"id": "R_SPECIAL", "when": {"r": {"in": [0.25, 0.75]}}, "then": "special"},
                    {"id": "R_REST", "when": {"r": {"not_in": [0.25, 0.75]}}, "then": "rest"},
                ],
            }
        )
    )
    assert validate_decision_table_spec(real_pass).passed is True

    real_ne_gap = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {"r": {"type": "real", "min": 0, "max": 1}},
                "rules": [{"id": "R_NOT_HALF", "when": {"r": {"ne": 0.5}}, "then": "other"}],
            }
        )
    )
    real_gap_report = validate_decision_table_spec(real_ne_gap)
    assert real_gap_report.passed is False
    assert real_gap_report.gaps == ({"r": Fraction(1, 2)},)


def test_first_match_numeric_partial_overlap_shadowed_and_case_generation() -> None:
    # Partial numeric overlap under first_match: PASS and generated cases respect prior negations.
    pass_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "first_match",
                "variables": {"age": {"type": "int", "min": 0, "max": 120}},
                "rules": [
                    {"id": "R_YOUTH", "when": {"age": {"lt": 18}}, "then": "youth"},
                    {"id": "R_ADULT", "when": {"age": {"lt": 65}}, "then": "adult"},
                    {"id": "R_SENIOR", "when": {}, "then": "senior"},
                ],
            }
        )
    )
    pass_report = validate_decision_table_spec(pass_spec)
    assert pass_report.passed is True
    assert pass_report.shadowed_rules == ()

    cases = generate_test_cases(pass_spec, prevalidated_report=pass_report)
    by_rule: dict[str, list[int]] = {"R_YOUTH": [], "R_ADULT": [], "R_SENIOR": []}
    for case in cases:
        age_val = case.inputs["age"]
        assert isinstance(age_val, int)
        by_rule[case.rule_id].append(age_val)

    assert by_rule["R_YOUTH"] and all(a < 18 for a in by_rule["R_YOUTH"])
    assert by_rule["R_ADULT"] and all(18 <= a < 65 for a in by_rule["R_ADULT"])
    assert by_rule["R_SENIOR"] and all(a >= 65 for a in by_rule["R_SENIOR"])

    # Shadowed numeric rule covered by the union of earlier numeric rules.
    shadow_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "first_match",
                "variables": {"age": {"type": "int", "min": 0, "max": 120}},
                "rules": [
                    {"id": "R_LOW", "when": {"age": {"lt": 50}}, "then": "low"},
                    {"id": "R_HIGH", "when": {"age": {"gte": 50}}, "then": "high"},
                    {"id": "R_SHADOWED", "when": {"age": {"gte": 20, "lte": 80}}, "then": "dead"},
                ],
            }
        )
    )
    shadow_report = validate_decision_table_spec(shadow_spec)
    assert shadow_report.passed is False
    assert shadow_report.shadowed_rules == ("R_SHADOWED",)


def test_then_canonical_equivalence_boundaries() -> None:
    # 1 (int) vs 1.0 (real/decimal) are type-distinct -> contradiction.
    diff_type = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {"x": {"type": "bool"}},
                "rules": [
                    {"id": "R1", "when": {"x": {"eq": True}}, "then": 1},
                    {"id": "R2", "when": {"x": {"eq": True}}, "then": 1.0},
                    {"id": "R3", "when": {"x": {"eq": False}}, "then": 0},
                ],
            }
        )
    )
    diff_report = validate_decision_table_spec(diff_type)
    assert diff_report.passed is False
    assert [(f.rule_a, f.rule_b) for f in diff_report.contradictions] == [("R1", "R2")]
    assert diff_report.redundant_overlaps == ()

    # 0.5 vs 0.50 and dicts with different key orders are canonically equal -> redundant overlap.
    same_raw = (
        '{"match_policy":"exclusive","variables":{"x":{"type":"bool"}},'
        '"rules":['
        '{"id":"R1","when":{"x":{"eq":true}},"then":{"a":0.5,"b":2}},'
        '{"id":"R2","when":{"x":{"eq":true}},"then":{"b":2,"a":0.50}},'
        '{"id":"R3","when":{"x":{"eq":false}},"then":{"a":0.0,"b":0}}'
        "]}"
    )
    same_spec = parse_decision_table_json(same_raw)
    same_report = validate_decision_table_spec(same_spec)
    assert same_report.passed is False
    assert same_report.contradictions == ()
    assert [(f.rule_a, f.rule_b) for f in same_report.redundant_overlaps] == [("R1", "R2")]


def test_validate_decision_table_fail_formatting_truncation_and_preview_controls() -> None:
    # 1. Exclusive FAIL formatting with all sections + truncation marker + Next step.
    fail_out = validate_decision_table(
        table_json=_dump(
            {
                "name": "broken_exclusive",
                "match_policy": "exclusive",
                "variables": {"x": {"type": "int", "min": 0, "max": 100}},
                "rules": [
                    {"id": "R_C1", "when": {"x": {"eq": 1}}, "then": "a"},
                    {"id": "R_C2", "when": {"x": {"eq": 1}}, "then": "b"},
                    {"id": "R_O1", "when": {"x": {"eq": 2}}, "then": "same"},
                    {"id": "R_O2", "when": {"x": {"eq": 2}}, "then": "same"},
                    {"id": "R_UNSAT", "when": {"x": {"gt": 10, "lt": 5}}, "then": "never"},
                ],
            }
        )
    )
    assert fail_out.startswith("Status: FAIL")
    assert "Table: broken_exclusive" in fail_out
    assert "Unsatisfiable rules" in fail_out
    assert "R_UNSAT" in fail_out
    assert "Gaps (uncovered counterexamples) (truncated; more gaps exist):" in fail_out
    assert "Contradictions (overlapping rules with different outputs):" in fail_out
    assert "R_C1 vs R_C2" in fail_out
    assert "Redundant overlaps (overlapping rules with identical outputs):" in fail_out
    assert "R_O1 vs R_O2" in fail_out
    assert "Next step:" in fail_out

    # 2. first_match FAIL formatting with Shadowed rules section.
    shadow_out = validate_decision_table(
        table_json=_dump(
            {
                "match_policy": "first_match",
                "variables": {"x": {"type": "bool"}},
                "rules": [
                    {"id": "R_ALL", "when": {}, "then": 1},
                    {"id": "R_SHADOW", "when": {"x": {"eq": True}}, "then": 2},
                ],
            }
        )
    )
    assert shadow_out.startswith("Status: FAIL")
    assert "Shadowed rules" in shadow_out
    assert "R_SHADOW" in shadow_out
    assert "Next step:" in shadow_out

    # 3. Huge FAIL output (> MAX_OUTPUT_CHARS) must still stay <= MAX_OUTPUT_CHARS AND keep
    #    the trailing Next step: guidance intact.
    long_var_names = [f"very_long_variable_name_{i:02d}_" + ("v" * 30) for i in range(12)]
    huge_vars: dict[str, object] = {name: {"type": "bool"} for name in long_var_names}
    huge_fail_out = validate_decision_table(
        table_json=_dump(
            {
                "variables": huge_vars,
                "rules": [
                    {
                        "id": "R_ONLY_ONE",
                        "when": {name: {"eq": True} for name in long_var_names},
                        "then": "one",
                    }
                ],
            }
        )
    )
    assert huge_fail_out.startswith("Status: FAIL")
    assert len(huge_fail_out) <= MAX_OUTPUT_CHARS
    assert "[truncated]" in huge_fail_out
    assert "\n\nNext step:" in huge_fail_out

    # 4. PASS preview cap (> 20 cases) and include_test_cases=False.
    many_cases_json = _dump(
        {
            "variables": {f"b{i}": {"type": "bool"} for i in range(5)},  # 32 combos > 20
            "rules": [{"id": "R_ALL", "when": {}, "then": "ok"}],
        }
    )
    preview_out = validate_decision_table(table_json=many_cases_json, include_test_cases=True)
    assert preview_out.startswith("Status: PASS")
    assert "Generated test cases: 32 total (showing 20 preview cases):" in preview_out
    assert "12 more cases available via `lapis_mata.core.load_pytest_cases()`" in preview_out

    no_cases_out = validate_decision_table(table_json=many_cases_json, include_test_cases=False)
    assert no_cases_out.startswith("Status: PASS")
    assert "Generated test cases:" not in no_cases_out


def test_case_generation_caps_fallback_and_additional_dos_limits() -> None:
    # 1. max_cases_per_rule and max_total_cases actively cap generated cases.
    numeric_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {"x": {"type": "int", "min": 0, "max": 100}},
                "rules": [
                    {"id": "R1", "when": {"x": {"lt": 25}}, "then": 1},
                    {"id": "R2", "when": {"x": {"gte": 25, "lt": 50}}, "then": 2},
                    {"id": "R3", "when": {"x": {"gte": 50, "lt": 75}}, "then": 3},
                    {"id": "R4", "when": {"x": {"gte": 75}}, "then": 4},
                ],
            }
        )
    )
    per_rule_capped = generate_test_cases(numeric_spec, max_cases_per_rule=2, max_total_cases=50)
    counts: dict[str, int] = {}
    for case in per_rule_capped:
        counts[case.rule_id] = counts.get(case.rule_id, 0) + 1
    assert all(cnt <= 2 for cnt in counts.values())

    total_capped = generate_test_cases(numeric_spec, max_cases_per_rule=5, max_total_cases=3)
    assert len(total_capped) == 3

    # Out-of-range cap values rejected.
    with pytest.raises(DecisionTableError, match="max_cases_per_rule"):
        generate_test_cases(numeric_spec, max_cases_per_rule=0)
    with pytest.raises(DecisionTableError, match="max_total_cases"):
        generate_test_cases(numeric_spec, max_total_cases=1_001)

    # 2. Pure discrete with cartesian_size (256) > max_total_cases (10) falls back to Z3 generator.
    discrete_256 = parse_decision_table_json(
        _dump(
            {
                "variables": {f"b{i}": {"type": "bool"} for i in range(8)},
                "rules": [
                    {"id": "R_T", "when": {"b0": {"eq": True}}, "then": "t"},
                    {"id": "R_F", "when": {"b0": {"eq": False}}, "then": "f"},
                ],
            }
        )
    )
    fallback_cases = generate_test_cases(discrete_256, max_total_cases=10)
    assert 2 <= len(fallback_cases) <= 10
    assert {c.rule_id for c in fallback_cases} == {"R_T", "R_F"}

    # 3. Additional DoS schema limits: MAX_ENUM_VALUES, MAX_IN_LIST_ITEMS, MAX_PREDICATE_NODES.
    too_many_enum = validate_decision_table(
        table_json=_dump(
            {
                "variables": {
                    "e": {"type": "enum", "values": [f"v{i}" for i in range(MAX_ENUM_VALUES + 1)]}
                },
                "rules": [{"id": "R1", "when": {}, "then": 1}],
            }
        )
    )
    assert too_many_enum.startswith("ERROR:")
    assert "exceeds max values" in too_many_enum

    too_many_in = validate_decision_table(
        table_json=_dump(
            {
                "variables": {"n": {"type": "int", "min": 0, "max": 1000}},
                "rules": [
                    {
                        "id": "R1",
                        "when": {"n": {"in": list(range(MAX_IN_LIST_ITEMS + 1))}},
                        "then": 1,
                    }
                ],
            }
        )
    )
    assert too_many_in.startswith("ERROR:")
    assert "exceeds max length" in too_many_in

    # 80 rules x 60 items = 4800 > MAX_PREDICATE_NODES (4096).
    assert 80 * 60 > MAX_PREDICATE_NODES
    too_many_nodes = validate_decision_table(
        table_json=_dump(
            {
                "variables": {"n": {"type": "int", "min": 0, "max": 100}},
                "rules": [
                    {"id": f"R{i}", "when": {"n": {"in": list(range(60))}}, "then": i}
                    for i in range(80)
                ],
            }
        )
    )
    assert too_many_nodes.startswith("ERROR:")
    assert "Total predicate complexity" in too_many_nodes

    # 4. Explicit engine="cartesian" rejects domains > MAX_CARTESIAN_SIZE.
    large_discrete = parse_decision_table_json(
        _dump(
            {
                "variables": {f"b{i}": {"type": "bool"} for i in range(14)},
                "rules": [{"id": "R1", "when": {}, "then": 1}],
            }
        )
    )
    with pytest.raises(DecisionTableError, match="Cartesian product size"):
        validate_decision_table_spec(large_discrete, engine="cartesian")

    # 5. contradictions_truncated and redundant_overlaps_truncated on both Cartesian and Z3.
    overlap_spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {"x": {"type": "bool"}},
                "rules": [
                    {"id": "C1", "when": {"x": {"eq": True}}, "then": 1},
                    {"id": "C2", "when": {"x": {"eq": True}}, "then": 2},
                    {"id": "C3", "when": {"x": {"eq": True}}, "then": 3},
                    {"id": "O1", "when": {"x": {"eq": False}}, "then": "same"},
                    {"id": "O2", "when": {"x": {"eq": False}}, "then": "same"},
                    {"id": "O3", "when": {"x": {"eq": False}}, "then": "same"},
                ],
            }
        )
    )
    for eng in ("cartesian", "z3"):
        rep = validate_decision_table_spec(overlap_spec, engine=eng, max_findings=2)
        assert rep.passed is False
        assert len(rep.contradictions) == 2
        assert rep.contradictions_truncated is True
        assert len(rep.redundant_overlaps) == 2
        assert rep.redundant_overlaps_truncated is True


def test_file_path_additional_invalid_cases(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    workspace.mkdir()

    # Non-UTF-8 binary content inside a .json file.
    bad_utf8 = workspace / "binary.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
    utf8_out = validate_decision_table(table_path="binary.json", cwd=str(workspace))
    assert utf8_out.startswith("ERROR:")
    assert "UTF-8" in utf8_out
    assert "Next step:" in utf8_out

    # Directory named `dir.json`.
    dir_json = workspace / "dir.json"
    dir_json.mkdir()
    dir_out = validate_decision_table(table_path="dir.json", cwd=str(workspace))
    assert dir_out.startswith("ERROR:")
    assert "regular file" in dir_out
    assert "Next step:" in dir_out

    # Control characters and forbidden leading prefixes (~ and -).
    for bad_path in ("a\x00.json", "a\nb.json", "~/spec.json", "-flag.json"):
        out = validate_decision_table(table_path=bad_path, cwd=str(workspace))
        assert out.startswith("ERROR:")
        assert "Next step:" in out


_REAL_PARAMETRIZE_SPEC = parse_decision_table_json(
    _dump(
        {
            "match_policy": "exclusive",
            "variables": {
                "ratio": {"type": "real", "min": 0, "max": 1},
                "is_vip": {"type": "bool"},
            },
            "rules": [
                {
                    "id": "R_LOW",
                    "when": {"ratio": {"lt": 0.5}},
                    "then": {"rate": 0.1},
                },
                {
                    "id": "R_HIGH_STD",
                    "when": {"ratio": {"gte": 0.5}, "is_vip": {"eq": False}},
                    "then": {"rate": 0.2},
                },
                {
                    "id": "R_HIGH_VIP",
                    "when": {"ratio": {"gte": 0.5}, "is_vip": {"eq": True}},
                    "then": {"rate": 0.3},
                },
            ],
        }
    )
)
_REAL_ARGNAMES, _REAL_ARGVALUES, _REAL_IDS = to_pytest_params(
    _REAL_PARAMETRIZE_SPEC,
    generate_test_cases(_REAL_PARAMETRIZE_SPEC),
)


@pytest.mark.parametrize(_REAL_ARGNAMES, _REAL_ARGVALUES, ids=_REAL_IDS)
def test_real_and_decimal_table_directly_drives_pytest_parametrize(
    ratio: Fraction,
    is_vip: bool,
    expected: dict[str, Decimal],
) -> None:
    if ratio < Fraction(1, 2):
        actual = {"rate": Decimal("0.1")}
    elif is_vip:
        actual = {"rate": Decimal("0.3")}
    else:
        actual = {"rate": Decimal("0.2")}
    assert actual == expected


def test_zero_with_extreme_exponent_is_rejected_without_oom() -> None:
    for bad_token in ("0e1000000000", "0e-1000000000", "-0e1000000000"):
        in_var = (
            '{"variables":{"r":{"type":"real","min":'
            + bad_token
            + ',"max":1}},"rules":[{"id":"R1","when":{},"then":1}]}'
        )
        out_var = validate_decision_table(table_json=in_var)
        assert out_var.startswith("ERROR:")
        assert "exponent exceeds" in out_var
        assert "Next step:" in out_var

        in_then = (
            '{"variables":{"x":{"type":"bool"}},'
            '"rules":[{"id":"R1","when":{},"then":{"amt":' + bad_token + "}}]}"
        )
        out_then = validate_decision_table(table_json=in_then)
        assert out_then.startswith("ERROR:")
        assert "exponent exceeds" in out_then
        assert "Next step:" in out_then

    # Normal bounded zero with small exponent is normalized cleanly to Decimal("0").
    ok_raw = (
        '{"variables":{"x":{"type":"bool"}},"rules":[{"id":"R1","when":{},"then":{"amt":0e-5}}]}'
    )
    ok_spec = parse_decision_table_json(ok_raw)
    assert ok_spec.rules[0].then_value == {"amt": Decimal("0")}
    ok_out = validate_decision_table(table_json=ok_raw)
    assert ok_out.startswith("Status: PASS")


def test_deeply_nested_json_rejected_before_recursion_error() -> None:
    deep_list = ("[" * 5_000) + ("]" * 5_000)
    out_list = validate_decision_table(table_json=deep_list)
    assert out_list.startswith("ERROR:")
    assert "nesting depth" in out_list
    assert "Next step:" in out_list

    deep_obj = ('{"a":' * 5_000) + "1" + ("}" * 5_000)
    out_obj = validate_decision_table(table_json=deep_obj)
    assert out_obj.startswith("ERROR:")
    assert "nesting depth" in out_obj
    assert "Next step:" in out_obj

    # Brackets inside string literals (including escaped quotes) must not trigger false positives.
    brackety_str = '[[[[[[[[[[[[[[[[[[[[[[\\"[{{{[[["'
    ok_out = validate_decision_table(
        table_json=_dump(
            {
                "description": brackety_str,
                "variables": {"x": {"type": "bool"}},
                "rules": [{"id": "R1", "when": {}, "then": brackety_str}],
            }
        )
    )
    assert ok_out.startswith("Status: PASS")


def test_to_pytest_params_and_load_pytest_cases_expected_argname_collision(
    tmp_path: Path,
) -> None:
    payload = _dump(
        {
            "variables": {"expected": {"type": "bool"}},
            "rules": [
                {"id": "R_T", "when": {"expected": {"eq": True}}, "then": "yes"},
                {"id": "R_F", "when": {"expected": {"eq": False}}, "then": "no"},
            ],
        }
    )
    spec = parse_decision_table_json(payload)
    cases = generate_test_cases(spec)

    with pytest.raises(DecisionTableError, match="collides with input variable"):
        to_pytest_params(spec, cases)

    with pytest.raises(DecisionTableError, match="Invalid `expected_argname`"):
        to_pytest_params(spec, cases, expected_argname="123bad")

    argnames, argvalues, ids = to_pytest_params(spec, cases, expected_argname="expected_output")
    assert argnames == ["expected", "expected_output"]
    assert len(argvalues) == len(ids) == 2

    spec_file = tmp_path / "expected_var.json"
    spec_file.write_text(payload, encoding="utf-8")
    with pytest.raises(DecisionTableError, match="collides with input variable"):
        load_pytest_cases(spec_file)
    loaded_names, loaded_values, _ = load_pytest_cases(spec_file, expected_argname="result")
    assert loaded_names == ["expected", "result"]
    assert len(loaded_values) == 2


def test_z3_exception_isolated_and_total_budget_shared_across_phases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import z3

    import lapis_mata.core.decision_table as dt_mod

    raw_json = _dump(
        {
            "variables": {"x": {"type": "int", "min": 0, "max": 10}},
            "rules": [{"id": "R1", "when": {}, "then": "ok"}],
        }
    )

    # 1. Z3Exception inside solver is converted into DecisionTableError / ERROR: string.
    def _raise_z3(self: z3.Solver, *assumptions: z3.BoolRef) -> z3.CheckSatResult:
        raise z3.Z3Exception("simulated internal z3 error")

    monkeypatch.setattr(z3.Solver, "check", _raise_z3)
    with pytest.raises(DecisionTableError, match="Z3 solver internal error"):
        validate_decision_table_spec(parse_decision_table_json(raw_json), engine="z3")
    err_out = validate_decision_table(table_json=raw_json)
    assert err_out.startswith("ERROR:")
    assert "Z3 solver internal error" in err_out
    assert "Next step:" in err_out

    monkeypatch.undo()

    # 2. Shared total budget: if validation consumes the budget, case generation stops immediately.
    calls = 0

    def _exhausted_after_validation() -> float:
        nonlocal calls
        calls += 1
        return 100.0 if calls == 1 else 200.0

    monkeypatch.setattr(dt_mod, "_now_monotonic", _exhausted_after_validation)
    budget_out = validate_decision_table(
        table_json=raw_json,
        include_test_cases=True,
        solver_timeout_ms=100,
    )
    assert budget_out.startswith("ERROR:")
    assert "exhausted total time budget" in budget_out
    assert "Next step:" in budget_out


def test_two_pass_z3_case_generation_guarantees_every_rule_gets_representative() -> None:
    # 6 disjoint numeric rules with max_cases_per_rule=5 and max_total_cases=6:
    # 2-pass generation must guarantee 1 case per rule (all 6 rules covered) instead of
    # letting R1 consume 5 of the 6 slots.
    spec = parse_decision_table_json(
        _dump(
            {
                "match_policy": "exclusive",
                "variables": {"x": {"type": "int", "min": 0, "max": 59}},
                "rules": [
                    {
                        "id": f"R{i}",
                        "when": {"x": {"gte": i * 10, "lte": i * 10 + 9}},
                        "then": i,
                    }
                    for i in range(6)
                ],
            }
        )
    )
    cases_6 = generate_test_cases(spec, max_cases_per_rule=5, max_total_cases=6)
    assert len(cases_6) == 6
    assert [c.rule_id for c in cases_6] == [f"R{i}" for i in range(6)]

    # With budget 10, all 6 rules still get >= 1 representative and 4 boundary cases fill the rest,
    # returned in stable rule-definition order.
    cases_10 = generate_test_cases(spec, max_cases_per_rule=5, max_total_cases=10)
    assert len(cases_10) == 10
    assert {c.rule_id for c in cases_10} == {f"R{i}" for i in range(6)}
    rule_order = [int(c.rule_id[1:]) for c in cases_10]
    assert rule_order == sorted(rule_order)
