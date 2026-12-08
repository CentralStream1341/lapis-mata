from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass
from fractions import Fraction
from typing import Literal

import z3

from lapis_mata.core.decision_table_schema import (
    DEFAULT_MAX_CASES_PER_RULE,
    DEFAULT_MAX_TOTAL_CASES,
    DEFAULT_SOLVER_TIMEOUT_MS,
    DEFAULT_TOTAL_TIMEOUT_MS,
    MAX_FINDINGS_PER_CATEGORY,
    BoolPredicate,
    BoolVariable,
    DecisionRule,
    DecisionTableError,
    DecisionTableSpec,
    EnumPredicate,
    EnumVariable,
    IntPredicate,
    IntVariable,
    MatchPolicy,
    RealPredicate,
    RealVariable,
    VariablePredicate,
    VariableSpec,
)

CaseValue = bool | str | int | Fraction


@dataclass(frozen=True)
class RulePairFinding:
    rule_a: str
    rule_b: str
    example_input: dict[str, CaseValue]


@dataclass(frozen=True)
class ValidationReport:
    passed: bool
    engine: Literal["cartesian", "z3"]
    match_policy: MatchPolicy
    gaps: tuple[dict[str, CaseValue], ...]
    gaps_truncated: bool
    contradictions: tuple[RulePairFinding, ...]
    contradictions_truncated: bool
    redundant_overlaps: tuple[RulePairFinding, ...]
    redundant_overlaps_truncated: bool
    shadowed_rules: tuple[str, ...]
    unsatisfiable_rules: tuple[str, ...]


@dataclass(frozen=True)
class DecisionTestCase:
    rule_id: str
    inputs: dict[str, CaseValue]
    expected: object


def _z3_eq(left: z3.ExprRef, right: z3.ExprRef) -> z3.BoolRef:
    return z3.Not(z3.Distinct(left, right))


def _z3_and(clauses: Sequence[z3.BoolRef], ctx: z3.Context) -> z3.BoolRef:
    if not clauses:
        return z3.BoolVal(True, ctx=ctx)
    if len(clauses) == 1:
        return clauses[0]
    return z3.And(clauses[0], *clauses[1:])


def _z3_or(clauses: Sequence[z3.BoolRef], ctx: z3.Context) -> z3.BoolRef:
    if not clauses:
        return z3.BoolVal(False, ctx=ctx)
    if len(clauses) == 1:
        return clauses[0]
    return z3.Or(clauses[0], *clauses[1:])


def _z3_frac(value: Fraction, ctx: z3.Context) -> z3.RatNumRef:
    return z3.Q(value.numerator, value.denominator, ctx=ctx)


@dataclass(frozen=True)
class _Z3EncodedEnv:
    ctx: z3.Context
    bool_vars: dict[str, z3.BoolRef]
    arith_vars: dict[str, z3.ArithRef]
    enum_index: dict[str, dict[str, int]]
    domain_constraint: z3.BoolRef
    rule_exprs: tuple[z3.BoolRef, ...]


def _encode_variable_predicate(
    var: VariableSpec,
    pred: VariablePredicate,
    env_bools: dict[str, z3.BoolRef],
    env_ariths: dict[str, z3.ArithRef],
    enum_index: dict[str, dict[str, int]],
    ctx: z3.Context,
) -> z3.BoolRef:
    clauses: list[z3.BoolRef] = []

    if isinstance(var, BoolVariable):
        assert isinstance(pred, BoolPredicate)
        z_bool = env_bools[var.name]
        if pred.eq is not None:
            clauses.append(z_bool if pred.eq else z3.Not(z_bool))
        if pred.ne is not None:
            clauses.append(z3.Not(z_bool) if pred.ne else z_bool)
        return _z3_and(clauses, ctx)

    if isinstance(var, EnumVariable):
        assert isinstance(pred, EnumPredicate)
        z_enum = env_ariths[var.name]
        mapping = enum_index[var.name]
        if pred.eq is not None:
            clauses.append(_z3_eq(z_enum, z3.IntVal(mapping[pred.eq], ctx=ctx)))
        if pred.ne is not None:
            clauses.append(z3.Distinct(z_enum, z3.IntVal(mapping[pred.ne], ctx=ctx)))
        if pred.in_values is not None:
            options = [
                _z3_eq(z_enum, z3.IntVal(mapping[enum_v], ctx=ctx)) for enum_v in pred.in_values
            ]
            clauses.append(_z3_or(options, ctx))
        if pred.not_in_values is not None:
            for enum_v in pred.not_in_values:
                clauses.append(z3.Distinct(z_enum, z3.IntVal(mapping[enum_v], ctx=ctx)))
        return _z3_and(clauses, ctx)

    if isinstance(var, IntVariable):
        assert isinstance(pred, IntPredicate)
        z_int = env_ariths[var.name]
        if pred.eq is not None:
            clauses.append(_z3_eq(z_int, z3.IntVal(pred.eq, ctx=ctx)))
        if pred.ne is not None:
            clauses.append(z3.Distinct(z_int, z3.IntVal(pred.ne, ctx=ctx)))
        if pred.lt is not None:
            clauses.append(z_int < z3.IntVal(pred.lt, ctx=ctx))
        if pred.lte is not None:
            clauses.append(z_int <= z3.IntVal(pred.lte, ctx=ctx))
        if pred.gt is not None:
            clauses.append(z_int > z3.IntVal(pred.gt, ctx=ctx))
        if pred.gte is not None:
            clauses.append(z_int >= z3.IntVal(pred.gte, ctx=ctx))
        if pred.in_values is not None:
            options = [_z3_eq(z_int, z3.IntVal(int_v, ctx=ctx)) for int_v in pred.in_values]
            clauses.append(_z3_or(options, ctx))
        if pred.not_in_values is not None:
            for int_v in pred.not_in_values:
                clauses.append(z3.Distinct(z_int, z3.IntVal(int_v, ctx=ctx)))
        return _z3_and(clauses, ctx)

    assert isinstance(var, RealVariable)
    assert isinstance(pred, RealPredicate)
    z_real = env_ariths[var.name]
    if pred.eq is not None:
        clauses.append(_z3_eq(z_real, _z3_frac(pred.eq, ctx)))
    if pred.ne is not None:
        clauses.append(z3.Distinct(z_real, _z3_frac(pred.ne, ctx)))
    if pred.lt is not None:
        clauses.append(z_real < _z3_frac(pred.lt, ctx))
    if pred.lte is not None:
        clauses.append(z_real <= _z3_frac(pred.lte, ctx))
    if pred.gt is not None:
        clauses.append(z_real > _z3_frac(pred.gt, ctx))
    if pred.gte is not None:
        clauses.append(z_real >= _z3_frac(pred.gte, ctx))
    if pred.in_values is not None:
        options = [_z3_eq(z_real, _z3_frac(real_v, ctx)) for real_v in pred.in_values]
        clauses.append(_z3_or(options, ctx))
    if pred.not_in_values is not None:
        for real_v in pred.not_in_values:
            clauses.append(z3.Distinct(z_real, _z3_frac(real_v, ctx)))
    return _z3_and(clauses, ctx)


def _encode_spec(spec: DecisionTableSpec) -> _Z3EncodedEnv:
    ctx = z3.Context()
    bool_vars: dict[str, z3.BoolRef] = {}
    arith_vars: dict[str, z3.ArithRef] = {}
    enum_index: dict[str, dict[str, int]] = {}
    domain_clauses: list[z3.BoolRef] = []

    for var in spec.variables:
        if isinstance(var, BoolVariable):
            bool_vars[var.name] = z3.Bool(var.name, ctx=ctx)
        elif isinstance(var, EnumVariable):
            z_var = z3.Int(var.name, ctx=ctx)
            arith_vars[var.name] = z_var
            enum_index[var.name] = {val: idx for idx, val in enumerate(var.values)}
            domain_clauses.append(z_var >= z3.IntVal(0, ctx=ctx))
            domain_clauses.append(z_var <= z3.IntVal(len(var.values) - 1, ctx=ctx))
        elif isinstance(var, IntVariable):
            z_var = z3.Int(var.name, ctx=ctx)
            arith_vars[var.name] = z_var
            domain_clauses.append(z_var >= z3.IntVal(var.effective_min, ctx=ctx))
            domain_clauses.append(z_var <= z3.IntVal(var.effective_max, ctx=ctx))
        else:
            z_var = z3.Real(var.name, ctx=ctx)
            arith_vars[var.name] = z_var
            min_const = _z3_frac(var.min_val, ctx)
            max_const = _z3_frac(var.max_val, ctx)
            domain_clauses.append(z_var >= min_const if var.min_inclusive else z_var > min_const)
            domain_clauses.append(z_var <= max_const if var.max_inclusive else z_var < max_const)

    rule_exprs: list[z3.BoolRef] = []
    for rule in spec.rules:
        pred_clauses: list[z3.BoolRef] = []
        for var in spec.variables:
            pred = rule.predicates.get(var.name)
            if pred is not None:
                pred_clauses.append(
                    _encode_variable_predicate(var, pred, bool_vars, arith_vars, enum_index, ctx)
                )
        rule_exprs.append(_z3_and(pred_clauses, ctx))

    return _Z3EncodedEnv(
        ctx=ctx,
        bool_vars=bool_vars,
        arith_vars=arith_vars,
        enum_index=enum_index,
        domain_constraint=_z3_and(domain_clauses, ctx),
        rule_exprs=tuple(rule_exprs),
    )


def _now_monotonic() -> float:
    return time.monotonic()


def _check_with_budget(
    solver: z3.Solver,
    *,
    deadline: float,
    per_query_timeout_ms: int,
    stage: str,
) -> z3.CheckSatResult:
    remaining_ms = int((deadline - _now_monotonic()) * 1_000)
    if remaining_ms <= 0:
        raise DecisionTableError(
            f"Z3 solver exceeded total time budget during `{stage}`.",
            "Simplify the decision table rules/domains or split it into smaller tables.",
        )
    query_timeout = max(1, min(per_query_timeout_ms, remaining_ms))
    solver.set("timeout", query_timeout)
    result = solver.check()
    if result == z3.unknown:
        reason = solver.reason_unknown() or "unknown"
        raise DecisionTableError(
            f"Z3 solver returned `unknown` ({reason}) during `{stage}`.",
            "Reduce rule complexity or narrow numeric domains and retry validation.",
        )
    return result


def _extract_model_assignment(
    spec: DecisionTableSpec,
    env: _Z3EncodedEnv,
    model: z3.ModelRef,
) -> dict[str, CaseValue]:
    assignment: dict[str, CaseValue] = {}
    for var in spec.variables:
        if isinstance(var, BoolVariable):
            val = model.evaluate(env.bool_vars[var.name], model_completion=True)
            if z3.is_true(val):
                assignment[var.name] = True
            elif z3.is_false(val):
                assignment[var.name] = False
            else:
                raise DecisionTableError(
                    f"Z3 model returned non-concrete bool for `{var.name}`.",
                    "Retry with simpler constraints or report this solver anomaly.",
                )
        elif isinstance(var, EnumVariable):
            val_arith = model.evaluate(env.arith_vars[var.name], model_completion=True)
            if not z3.is_int_value(val_arith):
                raise DecisionTableError(
                    f"Z3 model returned non-integer index for enum `{var.name}`.",
                    "Retry with simpler constraints.",
                )
            idx = val_arith.as_long()
            if idx < 0 or idx >= len(var.values):
                raise DecisionTableError(
                    f"Z3 model returned out-of-range enum index {idx} for `{var.name}`.",
                    "Check enum domain definitions.",
                )
            assignment[var.name] = var.values[idx]
        elif isinstance(var, IntVariable):
            val_arith = model.evaluate(env.arith_vars[var.name], model_completion=True)
            if not z3.is_int_value(val_arith):
                raise DecisionTableError(
                    f"Z3 model returned non-integer value for `{var.name}`.",
                    "Retry with simpler integer constraints.",
                )
            assignment[var.name] = val_arith.as_long()
        else:
            val_arith = model.evaluate(env.arith_vars[var.name], model_completion=True)
            if z3.is_rational_value(val_arith):
                assignment[var.name] = val_arith.as_fraction()
            elif z3.is_int_value(val_arith):
                assignment[var.name] = Fraction(val_arith.as_long(), 1)
            else:
                raise DecisionTableError(
                    f"Z3 model returned non-rational value for `{var.name}`.",
                    "Retry with linear real constraints.",
                )
    return assignment


def _blocking_clause_for_assignment(
    spec: DecisionTableSpec,
    env: _Z3EncodedEnv,
    assignment: dict[str, CaseValue],
) -> z3.BoolRef:
    diffs: list[z3.BoolRef] = []
    for var in spec.variables:
        val = assignment[var.name]
        if isinstance(var, BoolVariable):
            assert isinstance(val, bool)
            z_b = env.bool_vars[var.name]
            diffs.append(z3.Not(z_b) if val else z_b)
        elif isinstance(var, EnumVariable):
            assert isinstance(val, str)
            idx = env.enum_index[var.name][val]
            diffs.append(z3.Distinct(env.arith_vars[var.name], z3.IntVal(idx, ctx=env.ctx)))
        elif isinstance(var, IntVariable):
            assert isinstance(val, int) and not isinstance(val, bool)
            diffs.append(z3.Distinct(env.arith_vars[var.name], z3.IntVal(val, ctx=env.ctx)))
        else:
            assert isinstance(val, Fraction)
            diffs.append(z3.Distinct(env.arith_vars[var.name], _z3_frac(val, env.ctx)))
    return _z3_or(diffs, env.ctx)


def _predicates_may_intersect(
    var: VariableSpec,
    pred_a: VariablePredicate | None,
    pred_b: VariablePredicate | None,
) -> bool:
    """Fast sound O(1) pre-filter: returns False only when intersection is guaranteed empty."""
    if pred_a is None or pred_b is None:
        return True

    if isinstance(var, BoolVariable):
        assert isinstance(pred_a, BoolPredicate) and isinstance(pred_b, BoolPredicate)
        allowed_a = {True, False}
        if pred_a.eq is not None:
            allowed_a &= {pred_a.eq}
        if pred_a.ne is not None:
            allowed_a -= {pred_a.ne}
        allowed_b = {True, False}
        if pred_b.eq is not None:
            allowed_b &= {pred_b.eq}
        if pred_b.ne is not None:
            allowed_b -= {pred_b.ne}
        return bool(allowed_a & allowed_b)

    if isinstance(var, EnumVariable):
        assert isinstance(pred_a, EnumPredicate) and isinstance(pred_b, EnumPredicate)

        def _enum_set(p: EnumPredicate) -> set[str]:
            s = set(var.values)
            if p.eq is not None:
                s &= {p.eq}
            if p.ne is not None:
                s -= {p.ne}
            if p.in_values is not None:
                s &= set(p.in_values)
            if p.not_in_values is not None:
                s -= set(p.not_in_values)
            return s

        return bool(_enum_set(pred_a) & _enum_set(pred_b))

    if isinstance(var, IntVariable):
        assert isinstance(pred_a, IntPredicate) and isinstance(pred_b, IntPredicate)
        lo = var.effective_min
        hi = var.effective_max
        for p in (pred_a, pred_b):
            if p.eq is not None:
                lo = max(lo, p.eq)
                hi = min(hi, p.eq)
            if p.gte is not None:
                lo = max(lo, p.gte)
            if p.gt is not None:
                lo = max(lo, p.gt + 1)
            if p.lte is not None:
                hi = min(hi, p.lte)
            if p.lt is not None:
                hi = min(hi, p.lt - 1)
            if p.in_values is not None:
                lo = max(lo, min(p.in_values))
                hi = min(hi, max(p.in_values))
        return lo <= hi

    assert isinstance(var, RealVariable)
    assert isinstance(pred_a, RealPredicate) and isinstance(pred_b, RealPredicate)
    lo_r = var.min_val
    lo_inc = var.min_inclusive
    hi_r = var.max_val
    hi_inc = var.max_inclusive

    for pr in (pred_a, pred_b):
        if pr.eq is not None:
            if pr.eq > lo_r:
                lo_r, lo_inc = pr.eq, True
            if pr.eq < hi_r:
                hi_r, hi_inc = pr.eq, True
        if pr.gte is not None and pr.gte > lo_r:
            lo_r, lo_inc = pr.gte, True
        if pr.gt is not None:
            if pr.gt > lo_r or (pr.gt == lo_r and lo_inc):
                lo_r, lo_inc = pr.gt, False
        if pr.lte is not None and pr.lte < hi_r:
            hi_r, hi_inc = pr.lte, True
        if pr.lt is not None:
            if pr.lt < hi_r or (pr.lt == hi_r and hi_inc):
                hi_r, hi_inc = pr.lt, False
        if pr.in_values is not None:
            min_in = min(pr.in_values)
            max_in = max(pr.in_values)
            if min_in > lo_r:
                lo_r, lo_inc = min_in, True
            if max_in < hi_r:
                hi_r, hi_inc = max_in, True

    if lo_r > hi_r:
        return False
    return not (lo_r == hi_r and not (lo_inc and hi_inc))


def _rules_may_intersect(
    spec: DecisionTableSpec,
    rule_a: DecisionRule,
    rule_b: DecisionRule,
) -> bool:
    for var in spec.variables:
        if not _predicates_may_intersect(
            var, rule_a.predicates.get(var.name), rule_b.predicates.get(var.name)
        ):
            return False
    return True


def validate_with_z3(
    spec: DecisionTableSpec,
    *,
    per_query_timeout_ms: int = DEFAULT_SOLVER_TIMEOUT_MS,
    total_timeout_ms: int = DEFAULT_TOTAL_TIMEOUT_MS,
    max_findings: int = MAX_FINDINGS_PER_CATEGORY,
) -> ValidationReport:
    """Validate completeness, overlaps/contradictions, and dead rules using Z3 SMT."""
    try:
        return _validate_with_z3_impl(
            spec,
            per_query_timeout_ms=per_query_timeout_ms,
            total_timeout_ms=total_timeout_ms,
            max_findings=max_findings,
        )
    except z3.Z3Exception as exc:
        raise DecisionTableError(
            f"Z3 solver internal error during validation: {exc}",
            "Simplify the decision table constraints and retry validation.",
        ) from exc


def _validate_with_z3_impl(
    spec: DecisionTableSpec,
    *,
    per_query_timeout_ms: int,
    total_timeout_ms: int,
    max_findings: int,
) -> ValidationReport:
    deadline = _now_monotonic() + (total_timeout_ms / 1_000.0)
    env = _encode_spec(spec)

    base_solver = z3.Solver(ctx=env.ctx)
    base_solver.set("random_seed", 0)
    base_solver.add(env.domain_constraint)

    # 1. Detect unsatisfiable rules (rules whose own predicates never match inside domain).
    unsatisfiable_rules: list[str] = []
    satisfiable_indices: set[int] = set()
    for idx, rule in enumerate(spec.rules):
        base_solver.push()
        base_solver.add(env.rule_exprs[idx])
        res = _check_with_budget(
            base_solver,
            deadline=deadline,
            per_query_timeout_ms=per_query_timeout_ms,
            stage=f"unsatisfiable_check:{rule.rule_id}",
        )
        base_solver.pop()
        if res == z3.unsat:
            unsatisfiable_rules.append(rule.rule_id)
        else:
            satisfiable_indices.add(idx)

    # 2. Detect gaps (domain points covered by no rule).
    gaps: list[dict[str, CaseValue]] = []
    gaps_truncated = False
    gap_solver = z3.Solver(ctx=env.ctx)
    gap_solver.set("random_seed", 0)
    gap_solver.add(env.domain_constraint)
    gap_solver.add(z3.Not(_z3_or(env.rule_exprs, env.ctx)))

    while len(gaps) < max_findings:
        res = _check_with_budget(
            gap_solver,
            deadline=deadline,
            per_query_timeout_ms=per_query_timeout_ms,
            stage="gap_detection",
        )
        if res == z3.unsat:
            break
        assignment = _extract_model_assignment(spec, env, gap_solver.model())
        gaps.append(assignment)
        gap_solver.add(_blocking_clause_for_assignment(spec, env, assignment))

    if len(gaps) == max_findings:
        extra_res = _check_with_budget(
            gap_solver,
            deadline=deadline,
            per_query_timeout_ms=per_query_timeout_ms,
            stage="gap_truncation_check",
        )
        if extra_res == z3.sat:
            gaps_truncated = True

    # 3. Mode-specific overlap / contradiction / shadowed-rule checks.
    contradictions: list[RulePairFinding] = []
    contradictions_truncated = False
    redundant_overlaps: list[RulePairFinding] = []
    redundant_overlaps_truncated = False
    shadowed_rules: list[str] = []

    if spec.match_policy == "exclusive":
        n_rules = len(spec.rules)
        for i in range(n_rules):
            if i not in satisfiable_indices:
                continue
            rule_i = spec.rules[i]
            for j in range(i + 1, n_rules):
                if j not in satisfiable_indices:
                    continue
                rule_j = spec.rules[j]
                is_same_output = rule_i.canonical_then == rule_j.canonical_then
                if is_same_output and redundant_overlaps_truncated:
                    continue
                if not is_same_output and contradictions_truncated:
                    continue
                if not _rules_may_intersect(spec, rule_i, rule_j):
                    continue

                base_solver.push()
                base_solver.add(env.rule_exprs[i], env.rule_exprs[j])
                pair_res = _check_with_budget(
                    base_solver,
                    deadline=deadline,
                    per_query_timeout_ms=per_query_timeout_ms,
                    stage=f"pair_overlap:{rule_i.rule_id},{rule_j.rule_id}",
                )
                if pair_res == z3.sat:
                    example = _extract_model_assignment(spec, env, base_solver.model())
                    finding = RulePairFinding(
                        rule_a=rule_i.rule_id,
                        rule_b=rule_j.rule_id,
                        example_input=example,
                    )
                    if is_same_output:
                        if len(redundant_overlaps) < max_findings:
                            redundant_overlaps.append(finding)
                        else:
                            redundant_overlaps_truncated = True
                    else:
                        if len(contradictions) < max_findings:
                            contradictions.append(finding)
                        else:
                            contradictions_truncated = True
                base_solver.pop()
    else:
        # first_match: detect rules completely shadowed by earlier rules.
        prior_exprs: list[z3.BoolRef] = []
        for idx, rule in enumerate(spec.rules):
            if idx in satisfiable_indices and prior_exprs:
                base_solver.push()
                base_solver.add(env.rule_exprs[idx])
                base_solver.add(z3.Not(_z3_or(prior_exprs, env.ctx)))
                shadow_res = _check_with_budget(
                    base_solver,
                    deadline=deadline,
                    per_query_timeout_ms=per_query_timeout_ms,
                    stage=f"shadow_check:{rule.rule_id}",
                )
                base_solver.pop()
                if shadow_res == z3.unsat:
                    shadowed_rules.append(rule.rule_id)
            prior_exprs.append(env.rule_exprs[idx])

    passed = not (
        gaps or contradictions or redundant_overlaps or shadowed_rules or unsatisfiable_rules
    )
    return ValidationReport(
        passed=passed,
        engine="z3",
        match_policy=spec.match_policy,
        gaps=tuple(gaps),
        gaps_truncated=gaps_truncated,
        contradictions=tuple(contradictions),
        contradictions_truncated=contradictions_truncated,
        redundant_overlaps=tuple(redundant_overlaps),
        redundant_overlaps_truncated=redundant_overlaps_truncated,
        shadowed_rules=tuple(shadowed_rules),
        unsatisfiable_rules=tuple(unsatisfiable_rules),
    )


def _collect_numeric_boundary_candidates(
    spec: DecisionTableSpec,
) -> dict[str, tuple[int, ...] | tuple[Fraction, ...]]:
    """Collect deterministic candidate boundary points per numeric variable."""
    candidates: dict[str, tuple[int, ...] | tuple[Fraction, ...]] = {}

    for var in spec.variables:
        if isinstance(var, IntVariable):
            points: set[int] = {var.effective_min, var.effective_max}
            for rule in spec.rules:
                pred = rule.predicates.get(var.name)
                if not isinstance(pred, IntPredicate):
                    continue
                raw_nums: list[int] = []
                for bound in (pred.eq, pred.ne, pred.lt, pred.lte, pred.gt, pred.gte):
                    if bound is not None:
                        raw_nums.append(bound)
                if pred.in_values:
                    raw_nums.extend(pred.in_values)
                if pred.not_in_values:
                    raw_nums.extend(pred.not_in_values)
                for c in raw_nums:
                    for neighbor in (c - 1, c, c + 1):
                        if var.effective_min <= neighbor <= var.effective_max:
                            points.add(neighbor)
            candidates[var.name] = tuple(sorted(points))

        elif isinstance(var, RealVariable):
            anchors: set[Fraction] = {var.min_val, var.max_val}
            for rule in spec.rules:
                pred = rule.predicates.get(var.name)
                if not isinstance(pred, RealPredicate):
                    continue
                for bound_r in (pred.eq, pred.ne, pred.lt, pred.lte, pred.gt, pred.gte):
                    if bound_r is not None and var.min_val <= bound_r <= var.max_val:
                        anchors.add(bound_r)
                if pred.in_values:
                    for v in pred.in_values:
                        if var.min_val <= v <= var.max_val:
                            anchors.add(v)
                if pred.not_in_values:
                    for v in pred.not_in_values:
                        if var.min_val <= v <= var.max_val:
                            anchors.add(v)
            sorted_anchors = sorted(anchors)
            real_points: list[Fraction] = []
            for idx, pt in enumerate(sorted_anchors):
                in_lower = pt > var.min_val or (pt == var.min_val and var.min_inclusive)
                in_upper = pt < var.max_val or (pt == var.max_val and var.max_inclusive)
                if in_lower and in_upper:
                    real_points.append(pt)
                if idx + 1 < len(sorted_anchors):
                    mid = (pt + sorted_anchors[idx + 1]) / 2
                    real_points.append(mid)
            candidates[var.name] = tuple(dict.fromkeys(real_points))

    return candidates


def generate_z3_test_cases(
    spec: DecisionTableSpec,
    *,
    include_boundaries: bool = True,
    max_cases_per_rule: int = DEFAULT_MAX_CASES_PER_RULE,
    max_total_cases: int = DEFAULT_MAX_TOTAL_CASES,
    per_query_timeout_ms: int = DEFAULT_SOLVER_TIMEOUT_MS,
    total_timeout_ms: int = DEFAULT_TOTAL_TIMEOUT_MS,
) -> tuple[DecisionTestCase, ...]:
    """Deterministically generate representative + boundary test cases using Z3 (2-pass)."""
    try:
        return _generate_z3_test_cases_impl(
            spec,
            include_boundaries=include_boundaries,
            max_cases_per_rule=max_cases_per_rule,
            max_total_cases=max_total_cases,
            per_query_timeout_ms=per_query_timeout_ms,
            total_timeout_ms=total_timeout_ms,
        )
    except z3.Z3Exception as exc:
        raise DecisionTableError(
            f"Z3 solver internal error during test case generation: {exc}",
            "Simplify the decision table constraints and retry.",
        ) from exc


def _generate_z3_test_cases_impl(
    spec: DecisionTableSpec,
    *,
    include_boundaries: bool,
    max_cases_per_rule: int,
    max_total_cases: int,
    per_query_timeout_ms: int,
    total_timeout_ms: int,
) -> tuple[DecisionTestCase, ...]:
    deadline = _now_monotonic() + (total_timeout_ms / 1_000.0)
    env = _encode_spec(spec)
    boundary_candidates = _collect_numeric_boundary_candidates(spec) if include_boundaries else {}

    cases_by_rule: list[list[DecisionTestCase]] = [[] for _ in spec.rules]
    seen_inputs: set[tuple[tuple[str, str, CaseValue], ...]] = set()
    total_recorded = 0
    rule_solvers: list[z3.Solver] = []
    prior_exprs: list[z3.BoolRef] = []

    def _try_record(rule_idx: int, model: z3.ModelRef) -> bool:
        nonlocal total_recorded
        if total_recorded >= max_total_cases or len(cases_by_rule[rule_idx]) >= max_cases_per_rule:
            return False
        assignment = _extract_model_assignment(spec, env, model)
        key = tuple((k, type(assignment[k]).__name__, assignment[k]) for k in sorted(assignment))
        if key in seen_inputs:
            return False
        seen_inputs.add(key)
        rule = spec.rules[rule_idx]
        cases_by_rule[rule_idx].append(
            DecisionTestCase(
                rule_id=rule.rule_id,
                inputs=assignment,
                expected=rule.then_value,
            )
        )
        total_recorded += 1
        return True

    # Pass 1: Guarantee 1 representative case per rule (up to max_total_cases).
    for idx, rule in enumerate(spec.rules):
        effective_clauses: list[z3.BoolRef] = [env.domain_constraint, env.rule_exprs[idx]]
        if spec.match_policy == "first_match" and prior_exprs:
            effective_clauses.append(z3.Not(_z3_or(prior_exprs, env.ctx)))

        rule_solver = z3.Solver(ctx=env.ctx)
        rule_solver.set("random_seed", 0)
        rule_solver.add(_z3_and(effective_clauses, env.ctx))
        rule_solvers.append(rule_solver)

        if total_recorded < max_total_cases:
            rep_res = _check_with_budget(
                rule_solver,
                deadline=deadline,
                per_query_timeout_ms=per_query_timeout_ms,
                stage=f"case_generation_rep:{rule.rule_id}",
            )
            if rep_res == z3.sat:
                _try_record(idx, rule_solver.model())

        prior_exprs.append(env.rule_exprs[idx])

    # Pass 2: Distribute remaining case budget across rules for numeric boundary coverage.
    if include_boundaries and total_recorded < max_total_cases:
        sorted_vars = sorted(spec.variables, key=lambda v: v.name)
        for idx, rule in enumerate(spec.rules):
            if total_recorded >= max_total_cases:
                break
            if len(cases_by_rule[idx]) >= max_cases_per_rule:
                continue
            rule_solver = rule_solvers[idx]
            for var in sorted_vars:
                if (
                    len(cases_by_rule[idx]) >= max_cases_per_rule
                    or total_recorded >= max_total_cases
                ):
                    break
                pts = boundary_candidates.get(var.name)
                if not pts:
                    continue
                z_var = env.arith_vars[var.name]
                for pt in pts:
                    if (
                        len(cases_by_rule[idx]) >= max_cases_per_rule
                        or total_recorded >= max_total_cases
                    ):
                        break
                    rule_solver.push()
                    if isinstance(var, IntVariable):
                        assert isinstance(pt, int)
                        rule_solver.add(_z3_eq(z_var, z3.IntVal(pt, ctx=env.ctx)))
                    else:
                        assert isinstance(pt, Fraction)
                        rule_solver.add(_z3_eq(z_var, _z3_frac(pt, env.ctx)))
                    b_res = _check_with_budget(
                        rule_solver,
                        deadline=deadline,
                        per_query_timeout_ms=per_query_timeout_ms,
                        stage=f"case_generation_boundary:{rule.rule_id}:{var.name}",
                    )
                    if b_res == z3.sat:
                        _try_record(idx, rule_solver.model())
                    rule_solver.pop()

    ordered_cases: list[DecisionTestCase] = []
    for bucket in cases_by_rule:
        ordered_cases.extend(bucket)
    return tuple(ordered_cases)
