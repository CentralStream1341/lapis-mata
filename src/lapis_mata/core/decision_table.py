from __future__ import annotations

import itertools
import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

from lapis_mata.core.decision_table_schema import (
    DEFAULT_MAX_CASES_PER_RULE,
    DEFAULT_MAX_TOTAL_CASES,
    DEFAULT_SOLVER_TIMEOUT_MS,
    DEFAULT_TOTAL_TIMEOUT_MS,
    MAX_CARTESIAN_SIZE,
    MAX_FINDINGS_PER_CATEGORY,
    MAX_SOLVER_TIMEOUT_MS,
    BoolPredicate,
    BoolVariable,
    DecisionRule,
    DecisionTableError,
    DecisionTableSpec,
    EnumPredicate,
    EnumVariable,
    format_assignment,
    format_then_for_json,
    is_valid_identifier,
    load_decision_table_file,
    parse_decision_table_json,
)
from lapis_mata.core.decision_table_z3 import (
    CaseValue,
    DecisionTestCase,
    RulePairFinding,
    ValidationReport,
    generate_z3_test_cases,
    validate_with_z3,
)
from lapis_mata.core.redaction import (
    MAX_OUTPUT_CHARS,
    format_error,
    redact_secrets,
    truncate_output,
)

EngineChoice = Literal["auto", "cartesian", "z3"]

MAX_PREVIEW_CASES: int = 20
MAX_CASES_PER_RULE_LIMIT: int = 50
MAX_TOTAL_CASES_LIMIT: int = 1_000


def _now_monotonic() -> float:
    return time.monotonic()


def _matches_discrete_rule(rule: DecisionRule, assignment: dict[str, CaseValue]) -> bool:
    for var_name, pred in rule.predicates.items():
        val = assignment[var_name]
        if isinstance(pred, BoolPredicate):
            assert isinstance(val, bool)
            if pred.eq is not None and val != pred.eq:
                return False
            if pred.ne is not None and val == pred.ne:
                return False
        elif isinstance(pred, EnumPredicate):
            assert isinstance(val, str)
            if pred.eq is not None and val != pred.eq:
                return False
            if pred.ne is not None and val == pred.ne:
                return False
            if pred.in_values is not None and val not in pred.in_values:
                return False
            if pred.not_in_values is not None and val in pred.not_in_values:
                return False
        else:
            raise DecisionTableError(
                f"Cartesian engine received non-discrete predicate on `{var_name}`.",
                "Use `engine='auto'` or `engine='z3'` for numeric variables.",
            )
    return True


def _discrete_domain_values(spec: DecisionTableSpec) -> list[tuple[CaseValue, ...]]:
    domains: list[tuple[CaseValue, ...]] = []
    for var in spec.variables:
        if isinstance(var, BoolVariable):
            domains.append((False, True))
        elif isinstance(var, EnumVariable):
            domains.append(tuple(var.values))
        else:
            raise DecisionTableError(
                f"Cartesian engine only supports bool/enum variables "
                f"(got `{var.name}:{var.kind}`).",
                "Use `engine='auto'` or `engine='z3'` for tables containing numeric domains.",
            )
    return domains


def validate_with_cartesian(
    spec: DecisionTableSpec,
    *,
    max_findings: int = MAX_FINDINGS_PER_CATEGORY,
) -> ValidationReport:
    """Validate pure discrete tables via exact Cartesian product (`itertools.product`)."""
    cartesian_size = spec.discrete_cartesian_size()
    if cartesian_size is None:
        raise DecisionTableError(
            "Cartesian engine cannot validate tables with numeric (`int`/`real`) variables.",
            "Use `engine='auto'` or `engine='z3'`.",
        )
    if cartesian_size > MAX_CARTESIAN_SIZE:
        raise DecisionTableError(
            f"Cartesian product size ({cartesian_size}) exceeds limit ({MAX_CARTESIAN_SIZE}).",
            "Use `engine='auto'` or `engine='z3'` for large discrete domains.",
        )

    var_names = [var.name for var in spec.variables]
    domains = _discrete_domain_values(spec)

    n_rules = len(spec.rules)
    rule_hit_counts = [0] * n_rules
    rule_first_match_counts = [0] * n_rules

    gaps: list[dict[str, CaseValue]] = []
    gaps_truncated = False
    contradictions: list[RulePairFinding] = []
    contradictions_truncated = False
    redundant_overlaps: list[RulePairFinding] = []
    redundant_overlaps_truncated = False
    seen_pairs: set[tuple[int, int]] = set()

    for combo in itertools.product(*domains):
        assignment: dict[str, CaseValue] = dict(zip(var_names, combo, strict=True))
        matched_indices: list[int] = []
        for idx, rule in enumerate(spec.rules):
            if _matches_discrete_rule(rule, assignment):
                matched_indices.append(idx)
                rule_hit_counts[idx] += 1

        if not matched_indices:
            if len(gaps) < max_findings:
                gaps.append(assignment)
            else:
                gaps_truncated = True
            continue

        if spec.match_policy == "exclusive":
            if len(matched_indices) >= 2:
                for pos_a in range(len(matched_indices)):
                    idx_a = matched_indices[pos_a]
                    rule_a = spec.rules[idx_a]
                    for pos_b in range(pos_a + 1, len(matched_indices)):
                        idx_b = matched_indices[pos_b]
                        pair_key = (idx_a, idx_b)
                        if pair_key in seen_pairs:
                            continue
                        seen_pairs.add(pair_key)
                        rule_b = spec.rules[idx_b]
                        finding = RulePairFinding(
                            rule_a=rule_a.rule_id,
                            rule_b=rule_b.rule_id,
                            example_input=assignment,
                        )
                        if rule_a.canonical_then == rule_b.canonical_then:
                            if len(redundant_overlaps) < max_findings:
                                redundant_overlaps.append(finding)
                            else:
                                redundant_overlaps_truncated = True
                        else:
                            if len(contradictions) < max_findings:
                                contradictions.append(finding)
                            else:
                                contradictions_truncated = True
        else:
            rule_first_match_counts[matched_indices[0]] += 1

    unsatisfiable_rules = tuple(
        spec.rules[idx].rule_id for idx in range(n_rules) if rule_hit_counts[idx] == 0
    )
    shadowed_rules: tuple[str, ...] = ()
    if spec.match_policy == "first_match":
        shadowed_rules = tuple(
            spec.rules[idx].rule_id
            for idx in range(n_rules)
            if rule_hit_counts[idx] > 0 and rule_first_match_counts[idx] == 0
        )

    passed = not (
        gaps or contradictions or redundant_overlaps or shadowed_rules or unsatisfiable_rules
    )
    return ValidationReport(
        passed=passed,
        engine="cartesian",
        match_policy=spec.match_policy,
        gaps=tuple(gaps),
        gaps_truncated=gaps_truncated,
        contradictions=tuple(contradictions),
        contradictions_truncated=contradictions_truncated,
        redundant_overlaps=tuple(redundant_overlaps),
        redundant_overlaps_truncated=redundant_overlaps_truncated,
        shadowed_rules=shadowed_rules,
        unsatisfiable_rules=unsatisfiable_rules,
    )


def validate_decision_table_spec(
    spec: DecisionTableSpec,
    *,
    engine: EngineChoice = "auto",
    per_query_timeout_ms: int = DEFAULT_SOLVER_TIMEOUT_MS,
    total_timeout_ms: int = DEFAULT_TOTAL_TIMEOUT_MS,
    max_findings: int = MAX_FINDINGS_PER_CATEGORY,
) -> ValidationReport:
    """Validate a parsed DecisionTableSpec using Cartesian product or Z3 SMT."""
    if engine not in ("auto", "cartesian", "z3"):
        raise DecisionTableError(
            f"Unsupported engine `{engine}`.",
            'Choose one of `"auto"`, `"cartesian"`, or `"z3"`.',
        )
    if per_query_timeout_ms < 1 or per_query_timeout_ms > MAX_SOLVER_TIMEOUT_MS:
        raise DecisionTableError(
            f"`per_query_timeout_ms` ({per_query_timeout_ms}) must be in "
            f"1..{MAX_SOLVER_TIMEOUT_MS}.",
            f"Pass a timeout between 1 and {MAX_SOLVER_TIMEOUT_MS} ms.",
        )
    if total_timeout_ms < 1 or total_timeout_ms > MAX_SOLVER_TIMEOUT_MS * 3:
        raise DecisionTableError(
            f"`total_timeout_ms` ({total_timeout_ms}) must be in 1..{MAX_SOLVER_TIMEOUT_MS * 3}.",
            f"Pass a total timeout between 1 and {MAX_SOLVER_TIMEOUT_MS * 3} ms.",
        )
    if max_findings < 1 or max_findings > 100:
        raise DecisionTableError(
            f"`max_findings` ({max_findings}) must be in 1..100.",
            "Pass a `max_findings` value between 1 and 100.",
        )

    cartesian_size = spec.discrete_cartesian_size()
    use_cartesian = engine == "cartesian" or (
        engine == "auto" and cartesian_size is not None and cartesian_size <= MAX_CARTESIAN_SIZE
    )
    if use_cartesian:
        return validate_with_cartesian(spec, max_findings=max_findings)
    return validate_with_z3(
        spec,
        per_query_timeout_ms=per_query_timeout_ms,
        total_timeout_ms=total_timeout_ms,
        max_findings=max_findings,
    )


def generate_test_cases(
    spec: DecisionTableSpec,
    *,
    include_boundaries: bool = True,
    max_cases_per_rule: int = DEFAULT_MAX_CASES_PER_RULE,
    max_total_cases: int = DEFAULT_MAX_TOTAL_CASES,
    per_query_timeout_ms: int = DEFAULT_SOLVER_TIMEOUT_MS,
    total_timeout_ms: int = DEFAULT_TOTAL_TIMEOUT_MS,
    prevalidated_report: ValidationReport | None = None,
) -> tuple[DecisionTestCase, ...]:
    """Generate deterministic test cases from a validated (PASS) decision table."""
    if max_cases_per_rule < 1 or max_cases_per_rule > MAX_CASES_PER_RULE_LIMIT:
        raise DecisionTableError(
            f"`max_cases_per_rule` ({max_cases_per_rule}) must be in "
            f"1..{MAX_CASES_PER_RULE_LIMIT}.",
            f"Pass `max_cases_per_rule` between 1 and {MAX_CASES_PER_RULE_LIMIT}.",
        )
    if max_total_cases < 1 or max_total_cases > MAX_TOTAL_CASES_LIMIT:
        raise DecisionTableError(
            f"`max_total_cases` ({max_total_cases}) must be in 1..{MAX_TOTAL_CASES_LIMIT}.",
            f"Pass `max_total_cases` between 1 and {MAX_TOTAL_CASES_LIMIT}.",
        )

    report = prevalidated_report or validate_decision_table_spec(
        spec,
        per_query_timeout_ms=per_query_timeout_ms,
        total_timeout_ms=total_timeout_ms,
    )
    if not report.passed:
        raise DecisionTableError(
            "Cannot generate test cases from a decision table that failed validation.",
            "Fix gaps, contradictions, overlaps, and unreachable rules before generating tests.",
        )

    cartesian_size = spec.discrete_cartesian_size()
    if cartesian_size is not None and cartesian_size <= max_total_cases:
        var_names = [var.name for var in spec.variables]
        domains = _discrete_domain_values(spec)
        cases: list[DecisionTestCase] = []
        for combo in itertools.product(*domains):
            assignment: dict[str, CaseValue] = dict(zip(var_names, combo, strict=True))
            for rule in spec.rules:
                if _matches_discrete_rule(rule, assignment):
                    cases.append(
                        DecisionTestCase(
                            rule_id=rule.rule_id,
                            inputs=assignment,
                            expected=rule.then_value,
                        )
                    )
                    break
        return tuple(cases)

    return generate_z3_test_cases(
        spec,
        include_boundaries=include_boundaries,
        max_cases_per_rule=max_cases_per_rule,
        max_total_cases=max_total_cases,
        per_query_timeout_ms=per_query_timeout_ms,
        total_timeout_ms=total_timeout_ms,
    )


def to_pytest_params(
    spec: DecisionTableSpec,
    cases: Sequence[DecisionTestCase],
    *,
    expected_argname: str = "expected",
) -> tuple[list[str], list[tuple[object, ...]], list[str]]:
    """Convert generated cases into `(argnames, argvalues, ids)` for pytest.mark.parametrize."""
    if not is_valid_identifier(expected_argname):
        raise DecisionTableError(
            f"Invalid `expected_argname` `{expected_argname}`: must be a valid identifier.",
            "Pass a valid Python identifier for `expected_argname` (e.g. `expected_output`).",
        )
    if expected_argname in spec.variable_map:
        raise DecisionTableError(
            f"`expected_argname` (`{expected_argname}`) collides with input variable "
            f"`{expected_argname}`.",
            "Pass a non-conflicting `expected_argname` (e.g. `expected_output`).",
        )
    var_names = [var.name for var in spec.variables]
    argnames = [*var_names, expected_argname]
    argvalues: list[tuple[object, ...]] = []
    ids: list[str] = []
    for idx, case in enumerate(cases, start=1):
        row = tuple([*(case.inputs[name] for name in var_names), case.expected])
        argvalues.append(row)
        ids.append(f"{case.rule_id}#{idx}")
    return argnames, argvalues, ids


def load_pytest_cases(
    table_path: str | Path,
    *,
    cwd: str | Path | None = None,
    include_boundaries: bool = True,
    max_cases_per_rule: int = DEFAULT_MAX_CASES_PER_RULE,
    max_total_cases: int = DEFAULT_MAX_TOTAL_CASES,
    expected_argname: str = "expected",
) -> tuple[list[str], list[tuple[object, ...]], list[str]]:
    """Load, validate, and convert a decision table JSON file into parametrize inputs."""
    if cwd is not None:
        spec = load_decision_table_file(cwd, str(table_path))
    else:
        path_obj = Path(table_path)
        if not path_obj.is_absolute():
            spec = load_decision_table_file(Path.cwd(), str(path_obj))
        else:
            spec = load_decision_table_file(path_obj.parent, path_obj.name)

    cases = generate_test_cases(
        spec,
        include_boundaries=include_boundaries,
        max_cases_per_rule=max_cases_per_rule,
        max_total_cases=max_total_cases,
    )
    return to_pytest_params(spec, cases, expected_argname=expected_argname)


def _format_report_output(
    spec: DecisionTableSpec,
    report: ValidationReport,
    cases: Sequence[DecisionTestCase] | None,
) -> str:
    lines: list[str] = [
        f"Status: {'PASS' if report.passed else 'FAIL'}",
        f"Engine: {report.engine}",
        f"Match policy: {report.match_policy}",
        (
            f"Summary: variables={len(spec.variables)}, rules={len(spec.rules)}, "
            f"gaps={len(report.gaps)}{'+' if report.gaps_truncated else ''}, "
            f"contradictions={len(report.contradictions)}"
            f"{'+' if report.contradictions_truncated else ''}, "
            f"redundant_overlaps={len(report.redundant_overlaps)}"
            f"{'+' if report.redundant_overlaps_truncated else ''}, "
            f"shadowed_rules={len(report.shadowed_rules)}, "
            f"unsatisfiable_rules={len(report.unsatisfiable_rules)}"
        ),
    ]

    if spec.name:
        lines.append(f"Table: {spec.name}")

    if report.unsatisfiable_rules:
        lines.append("")
        lines.append("Unsatisfiable rules (never match inside declared domains):")
        for rule_id in report.unsatisfiable_rules:
            lines.append(f"  - {rule_id}")

    if report.shadowed_rules:
        lines.append("")
        lines.append("Shadowed rules (completely covered by earlier rules under first_match):")
        for rule_id in report.shadowed_rules:
            lines.append(f"  - {rule_id}")

    if report.gaps:
        lines.append("")
        suffix = " (truncated; more gaps exist)" if report.gaps_truncated else ""
        lines.append(f"Gaps (uncovered counterexamples){suffix}:")
        for idx, gap in enumerate(report.gaps, start=1):
            lines.append(
                f"  {idx}. {json.dumps(format_assignment(gap), ensure_ascii=False, sort_keys=True)}"
            )

    if report.contradictions:
        lines.append("")
        suffix = (
            " (truncated; more contradictions exist)" if report.contradictions_truncated else ""
        )
        lines.append(f"Contradictions (overlapping rules with different outputs){suffix}:")
        for idx, finding in enumerate(report.contradictions, start=1):
            example = json.dumps(
                format_assignment(finding.example_input), ensure_ascii=False, sort_keys=True
            )
            lines.append(f"  {idx}. {finding.rule_a} vs {finding.rule_b} at {example}")

    if report.redundant_overlaps:
        lines.append("")
        suffix = " (truncated; more overlaps exist)" if report.redundant_overlaps_truncated else ""
        lines.append(f"Redundant overlaps (overlapping rules with identical outputs){suffix}:")
        for idx, finding in enumerate(report.redundant_overlaps, start=1):
            example = json.dumps(
                format_assignment(finding.example_input), ensure_ascii=False, sort_keys=True
            )
            lines.append(f"  {idx}. {finding.rule_a} vs {finding.rule_b} at {example}")

    next_step_suffix = ""
    if not report.passed:
        next_step_suffix = (
            "\n\nNext step: Resolve the listed gaps/contradictions/overlaps/unreachable rules "
            "(or present A/B options to the human for uncovered cases) and re-run validation."
        )
    elif cases is not None:
        preview = cases[:MAX_PREVIEW_CASES]
        lines.append("")
        lines.append(
            f"Generated test cases: {len(cases)} total (showing {len(preview)} preview cases):"
        )
        for idx, case in enumerate(preview, start=1):
            payload = {
                "rule_id": case.rule_id,
                "inputs": format_assignment(case.inputs),
                "expected": format_then_for_json(case.expected),
            }
            lines.append(f"  {idx}. {json.dumps(payload, ensure_ascii=False, sort_keys=True)}")
        if len(cases) > len(preview):
            lines.append(
                f"  ... ({len(cases) - len(preview)} more cases available via "
                "`lapis_mata.core.load_pytest_cases()`)"
            )

    body = redact_secrets("\n".join(lines))
    if next_step_suffix:
        body_budget = max(0, MAX_OUTPUT_CHARS - len(next_step_suffix))
        return f"{truncate_output(body, max_chars=body_budget)}{next_step_suffix}"
    return truncate_output(body, max_chars=MAX_OUTPUT_CHARS)


def validate_decision_table(
    *,
    table_json: str | None = None,
    table_path: str | None = None,
    cwd: str | None = None,
    include_test_cases: bool = True,
    max_cases_per_rule: int = DEFAULT_MAX_CASES_PER_RULE,
    max_total_cases: int = DEFAULT_MAX_TOTAL_CASES,
    solver_timeout_ms: int = DEFAULT_SOLVER_TIMEOUT_MS,
) -> str:
    """MCP-facing core entrypoint: validate a decision table and return a bounded report string."""
    has_json = table_json is not None
    has_path = table_path is not None

    if has_json and has_path:
        return format_error(
            "Both `table_json` and `table_path` were provided; specify exactly one input source.",
            "Pass either `table_json` (inline JSON) or `table_path` + `cwd` (workspace file).",
        )
    if not has_json and not has_path:
        return format_error(
            "Neither `table_json` nor `table_path` was provided.",
            "Pass either `table_json` or `table_path` + `cwd` to validate a decision table.",
        )

    if solver_timeout_ms < 1 or solver_timeout_ms > MAX_SOLVER_TIMEOUT_MS:
        return format_error(
            f"`solver_timeout_ms` ({solver_timeout_ms}) must be between 1 and "
            f"{MAX_SOLVER_TIMEOUT_MS}.",
            f"Pass a `solver_timeout_ms` value in 1..{MAX_SOLVER_TIMEOUT_MS}.",
        )
    if max_cases_per_rule < 1 or max_cases_per_rule > MAX_CASES_PER_RULE_LIMIT:
        return format_error(
            f"`max_cases_per_rule` ({max_cases_per_rule}) must be between 1 and "
            f"{MAX_CASES_PER_RULE_LIMIT}.",
            f"Pass a `max_cases_per_rule` value in 1..{MAX_CASES_PER_RULE_LIMIT}.",
        )
    if max_total_cases < 1 or max_total_cases > MAX_TOTAL_CASES_LIMIT:
        return format_error(
            f"`max_total_cases` ({max_total_cases}) must be between 1 and {MAX_TOTAL_CASES_LIMIT}.",
            f"Pass a `max_total_cases` value in 1..{MAX_TOTAL_CASES_LIMIT}.",
        )

    try:
        if has_path:
            assert table_path is not None
            if cwd is None or not cwd.strip():
                return format_error(
                    "`cwd` is required when `table_path` is provided.",
                    "Pass the target workspace directory in `cwd` alongside `table_path`.",
                )
            spec = load_decision_table_file(cwd, table_path)
        else:
            assert table_json is not None
            spec = parse_decision_table_json(table_json)

        total_budget_ms = max(DEFAULT_TOTAL_TIMEOUT_MS, solver_timeout_ms * 2)
        started = _now_monotonic()
        report = validate_decision_table_spec(
            spec,
            per_query_timeout_ms=solver_timeout_ms,
            total_timeout_ms=total_budget_ms,
        )
        cases: tuple[DecisionTestCase, ...] | None = None
        if report.passed and include_test_cases:
            elapsed_ms = int((_now_monotonic() - started) * 1_000)
            remaining_budget_ms = total_budget_ms - elapsed_ms
            if remaining_budget_ms <= 0:
                raise DecisionTableError(
                    "Decision table validation exhausted total time budget before test case "
                    "generation.",
                    "Simplify the decision table or call with `include_test_cases=False`.",
                )
            cases = generate_test_cases(
                spec,
                max_cases_per_rule=max_cases_per_rule,
                max_total_cases=max_total_cases,
                per_query_timeout_ms=min(solver_timeout_ms, remaining_budget_ms),
                total_timeout_ms=remaining_budget_ms,
                prevalidated_report=report,
            )
        return _format_report_output(spec, report, cases)
    except DecisionTableError as exc:
        return format_error(exc.message, exc.next_step)
