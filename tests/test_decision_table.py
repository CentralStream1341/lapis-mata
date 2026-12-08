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
    # Verify every Z3-generated gap counterexample truly matches zero rules.
    for gap in smt.gaps:
        assert not any(_matches_discrete_rule(rule, gap) for rule in spec.rules)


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
    import time

    spec = parse_decision_table_json(
        _dump(
            {
                "variables": {"x": {"type": "int", "min": 0, "max": 10}},
                "rules": [{"id": "R1", "when": {}, "then": "ok"}],
            }
        )
    )

    # Simulate an already-expired monotonic deadline deterministically without flakiness.
    ticks = iter([100.0, 200.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))

    with pytest.raises(DecisionTableError, match="exceeded total time budget"):
        validate_decision_table_spec(spec, engine="z3", total_timeout_ms=10)
