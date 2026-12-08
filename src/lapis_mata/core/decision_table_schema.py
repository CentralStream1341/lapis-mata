from __future__ import annotations

import fnmatch
import json
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Literal

MatchPolicy = Literal["exclusive", "first_match"]

MAX_INPUT_BYTES: int = 256 * 1024
MAX_JSON_DEPTH: int = 16
MAX_VARIABLES: int = 32
MAX_RULES: int = 256
MAX_ENUM_VALUES: int = 64
MAX_IN_LIST_ITEMS: int = 64
MAX_PREDICATE_NODES: int = 4_096
MAX_NUMERIC_TOKEN_LEN: int = 64
MAX_DECIMAL_EXPONENT: int = 100
MAX_ABS_INT: int = 10**18
MAX_CARTESIAN_SIZE: int = 10_000
MAX_FINDINGS_PER_CATEGORY: int = 20
DEFAULT_SOLVER_TIMEOUT_MS: int = 2_000
DEFAULT_TOTAL_TIMEOUT_MS: int = 5_000
MAX_SOLVER_TIMEOUT_MS: int = 10_000
DEFAULT_MAX_CASES_PER_RULE: int = 5
DEFAULT_MAX_TOTAL_CASES: int = 200
MAX_METADATA_TEXT_LEN: int = 500
MAX_IDENTIFIER_LEN: int = 64

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_ALLOWED_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {"match_policy", "variables", "rules", "name", "description"}
)
_ALLOWED_RULE_KEYS: frozenset[str] = frozenset({"id", "when", "then"})
_ALLOWED_BOOL_PRED_KEYS: frozenset[str] = frozenset({"eq", "ne"})
_ALLOWED_ENUM_PRED_KEYS: frozenset[str] = frozenset({"eq", "ne", "in", "not_in"})
_ALLOWED_NUMERIC_PRED_KEYS: frozenset[str] = frozenset(
    {"eq", "ne", "lt", "lte", "gt", "gte", "in", "not_in"}
)

_FORBIDDEN_FILE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "id_rsa*",
    "id_ed25519*",
    "*credentials*.json",
    "*secret*.json",
    "*secret*.yaml",
    "*secret*.yml",
    "*secret*.toml",
    "*secret*.txt",
    "*secret*.env",
    "*token*.json",
    "*token*.yaml",
    "*token*.yml",
    "*token*.toml",
    "*token*.txt",
    "secret",
    "secrets",
    "token",
    "tokens",
)


class DecisionTableError(ValueError):
    """Actionable error raised when a decision table input or execution violates boundaries."""

    def __init__(self, message: str, next_step: str) -> None:
        super().__init__(message)
        self.message = message
        self.next_step = next_step


@dataclass(frozen=True)
class StrictReal:
    """Exact JSON decimal token parsed without IEEE-754 float conversion."""

    raw: str
    decimal: Decimal
    fraction: Fraction


@dataclass(frozen=True)
class BoolVariable:
    name: str
    kind: Literal["bool"] = "bool"


@dataclass(frozen=True)
class EnumVariable:
    name: str
    values: tuple[str, ...]
    kind: Literal["enum"] = "enum"


@dataclass(frozen=True)
class IntVariable:
    name: str
    min_val: int
    max_val: int
    min_inclusive: bool = True
    max_inclusive: bool = True
    kind: Literal["int"] = "int"

    @property
    def effective_min(self) -> int:
        return self.min_val if self.min_inclusive else self.min_val + 1

    @property
    def effective_max(self) -> int:
        return self.max_val if self.max_inclusive else self.max_val - 1


@dataclass(frozen=True)
class RealVariable:
    name: str
    min_val: Fraction
    max_val: Fraction
    min_inclusive: bool = True
    max_inclusive: bool = True
    kind: Literal["real"] = "real"


VariableSpec = BoolVariable | EnumVariable | IntVariable | RealVariable


@dataclass(frozen=True)
class BoolPredicate:
    eq: bool | None = None
    ne: bool | None = None


@dataclass(frozen=True)
class EnumPredicate:
    eq: str | None = None
    ne: str | None = None
    in_values: tuple[str, ...] | None = None
    not_in_values: tuple[str, ...] | None = None


@dataclass(frozen=True)
class IntPredicate:
    eq: int | None = None
    ne: int | None = None
    lt: int | None = None
    lte: int | None = None
    gt: int | None = None
    gte: int | None = None
    in_values: tuple[int, ...] | None = None
    not_in_values: tuple[int, ...] | None = None


@dataclass(frozen=True)
class RealPredicate:
    eq: Fraction | None = None
    ne: Fraction | None = None
    lt: Fraction | None = None
    lte: Fraction | None = None
    gt: Fraction | None = None
    gte: Fraction | None = None
    in_values: tuple[Fraction, ...] | None = None
    not_in_values: tuple[Fraction, ...] | None = None


VariablePredicate = BoolPredicate | EnumPredicate | IntPredicate | RealPredicate


@dataclass(frozen=True)
class DecisionRule:
    rule_id: str
    predicates: dict[str, VariablePredicate]
    then_value: object
    canonical_then: str


@dataclass(frozen=True)
class DecisionTableSpec:
    match_policy: MatchPolicy
    variables: tuple[VariableSpec, ...]
    variable_map: dict[str, VariableSpec]
    rules: tuple[DecisionRule, ...]
    name: str | None = None
    description: str | None = None

    @property
    def is_pure_discrete(self) -> bool:
        return all(isinstance(v, (BoolVariable, EnumVariable)) for v in self.variables)

    def discrete_cartesian_size(self) -> int | None:
        if not self.is_pure_discrete:
            return None
        total = 1
        for var in self.variables:
            if isinstance(var, BoolVariable):
                total *= 2
            elif isinstance(var, EnumVariable):
                total *= len(var.values)
        return total


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_json_constant(token: str) -> object:
    raise DecisionTableError(
        f"Non-finite JSON numeric constant `{token}` is forbidden.",
        "Replace NaN/Infinity values with finite numbers and re-run validation.",
    )


def _parse_json_int(token: str) -> int:
    if len(token) > MAX_NUMERIC_TOKEN_LEN:
        raise DecisionTableError(
            f"Integer literal exceeds maximum token length ({MAX_NUMERIC_TOKEN_LEN} chars).",
            "Use bounded integer literals within +/-10^18.",
        )
    value = int(token)
    if abs(value) > MAX_ABS_INT:
        raise DecisionTableError(
            f"Integer literal {token} exceeds maximum absolute bound ({MAX_ABS_INT}).",
            "Keep integer bounds and literals within +/-10^18.",
        )
    return value


def _parse_json_float(token: str) -> StrictReal:
    if len(token) > MAX_NUMERIC_TOKEN_LEN:
        raise DecisionTableError(
            f"Decimal literal exceeds maximum token length ({MAX_NUMERIC_TOKEN_LEN} chars).",
            "Use shorter finite decimal literals.",
        )
    try:
        dec = Decimal(token)
    except InvalidOperation as exc:
        raise DecisionTableError(
            f"Invalid decimal literal `{token}`: {exc}",
            "Provide a valid finite JSON number.",
        ) from exc
    if not dec.is_finite():
        raise DecisionTableError(
            f"Non-finite decimal literal `{token}` is forbidden.",
            "Replace non-finite numbers with finite decimals.",
        )
    exp = dec.as_tuple().exponent
    if not isinstance(exp, int):
        raise DecisionTableError(
            f"Non-finite decimal literal `{token}` is forbidden.",
            "Replace non-finite numbers with finite decimals.",
        )
    if abs(dec.adjusted()) > MAX_DECIMAL_EXPONENT or abs(exp) > MAX_DECIMAL_EXPONENT:
        raise DecisionTableError(
            f"Decimal literal `{token}` exponent exceeds +/-{MAX_DECIMAL_EXPONENT}.",
            f"Keep decimal magnitudes within 10^-{MAX_DECIMAL_EXPONENT}.."
            f"10^{MAX_DECIMAL_EXPONENT}.",
        )
    normalized_dec = Decimal("0") if dec.is_zero() else dec
    frac = Fraction(normalized_dec)
    return StrictReal(raw=token, decimal=normalized_dec, fraction=frac)


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, val in pairs:
        if key in obj:
            raise DecisionTableError(
                f"Duplicate JSON object key `{key}` is forbidden.",
                f"Remove the duplicate key `{key}` from the decision table JSON.",
            )
        obj[key] = val
    return obj


def is_valid_identifier(name: str) -> bool:
    return bool(_IDENTIFIER_RE.match(name))


def _prescan_json_depth(raw_json: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject excessively nested JSON before calling json.loads to prevent RecursionError."""
    depth = 0
    in_string = False
    escaped = False
    for ch in raw_json:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise DecisionTableError(
                    f"JSON nesting depth exceeds maximum allowed depth ({max_depth}).",
                    f"Flatten the decision table JSON to at most {max_depth} nesting levels.",
                )
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _enforce_max_json_depth(root: object, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[object, int]] = [(root, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise DecisionTableError(
                f"JSON nesting depth exceeds maximum allowed depth ({max_depth}).",
                f"Flatten the decision table JSON to at most {max_depth} nesting levels.",
            )
        if isinstance(current, dict):
            for value in current.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _normalize_then_value(value: object) -> object:
    """Convert StrictReal leaves inside `then` into exact Decimal values."""
    if isinstance(value, StrictReal):
        return value.decimal
    if isinstance(value, dict):
        return {k: _normalize_then_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_then_value(item) for item in value]
    return value


def _encode_canonical_tagged(value: object) -> object:
    """Type-tagged canonical JSON representation distinguishing bool/int/decimal."""
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", value]
    if isinstance(value, StrictReal):
        frac = value.fraction
        return ["real", f"{frac.numerator}/{frac.denominator}"]
    if isinstance(value, Decimal):
        frac = Fraction(value)
        return ["real", f"{frac.numerator}/{frac.denominator}"]
    if isinstance(value, str):
        return ["str", value]
    if isinstance(value, list):
        return ["list", [_encode_canonical_tagged(item) for item in value]]
    if isinstance(value, dict):
        return [
            "dict",
            [[str(k), _encode_canonical_tagged(v)] for k, v in sorted(value.items())],
        ]
    raise DecisionTableError(
        f"Unsupported value type in `then`: {type(value).__name__}.",
        "Use standard JSON values in rule `then` outputs.",
    )


def _canonical_then_key(value: object) -> str:
    return json.dumps(_encode_canonical_tagged(value), separators=(",", ":"), ensure_ascii=False)


def _as_fraction(value: object, context: str) -> Fraction:
    if isinstance(value, StrictReal):
        return value.fraction
    if _is_strict_int(value):
        assert isinstance(value, int)
        return Fraction(value, 1)
    raise DecisionTableError(
        f"{context} must be a finite number (int or decimal), got {type(value).__name__}.",
        f"Provide a finite numeric value for {context}.",
    )


def _as_strict_int(value: object, context: str) -> int:
    if _is_strict_int(value):
        assert isinstance(value, int)
        return value
    raise DecisionTableError(
        f"{context} must be an integer (not bool or decimal), got {type(value).__name__}.",
        f"Provide an integer value for {context}.",
    )


def _as_strict_bool(value: object, context: str) -> bool:
    if isinstance(value, bool):
        return value
    raise DecisionTableError(
        f"{context} must be a boolean, got {type(value).__name__}.",
        f"Provide `true` or `false` for {context}.",
    )


def _as_nonempty_str(value: object, context: str, *, max_len: int = MAX_IDENTIFIER_LEN) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DecisionTableError(
            f"{context} must be a non-empty string.",
            f"Provide a non-empty string for {context}.",
        )
    if len(value) > max_len:
        raise DecisionTableError(
            f"{context} exceeds maximum length ({max_len} chars).",
            f"Shorten {context} to at most {max_len} characters.",
        )
    return value


def _parse_variable(name: str, raw: object) -> VariableSpec:
    if not _IDENTIFIER_RE.match(name):
        raise DecisionTableError(
            f"Invalid variable name `{name}`: must match ^[A-Za-z_][A-Za-z0-9_]{{0,63}}$.",
            "Use valid Python-identifier variable names in `variables`.",
        )
    if not isinstance(raw, dict):
        raise DecisionTableError(
            f"Variable `{name}` definition must be a JSON object.",
            f'Define `variables.{name}` as an object with a `"type"` field.',
        )
    var_type = raw.get("type")
    if var_type == "bool":
        unknown = set(raw.keys()) - {"type"}
        if unknown:
            raise DecisionTableError(
                f"Unknown keys in bool variable `{name}`: {sorted(unknown)}.",
                'Use only `{"type": "bool"}` for boolean variables.',
            )
        return BoolVariable(name=name)

    if var_type == "enum":
        unknown = set(raw.keys()) - {"type", "values"}
        if unknown:
            raise DecisionTableError(
                f"Unknown keys in enum variable `{name}`: {sorted(unknown)}.",
                'Use only `{"type": "enum", "values": [...]}` for enum variables.',
            )
        raw_values = raw.get("values")
        if not isinstance(raw_values, list) or not raw_values:
            raise DecisionTableError(
                f"Enum variable `{name}` requires a non-empty `values` list.",
                f"Specify at least one string value in `variables.{name}.values`.",
            )
        if len(raw_values) > MAX_ENUM_VALUES:
            raise DecisionTableError(
                f"Enum variable `{name}` exceeds max values ({MAX_ENUM_VALUES}).",
                f"Reduce `variables.{name}.values` to at most {MAX_ENUM_VALUES} items.",
            )
        seen: set[str] = set()
        values: list[str] = []
        for idx, item in enumerate(raw_values):
            val = _as_nonempty_str(item, f"variables.{name}.values[{idx}]")
            if val in seen:
                raise DecisionTableError(
                    f"Duplicate enum value `{val}` in variable `{name}`.",
                    f"Remove duplicate `{val}` from `variables.{name}.values`.",
                )
            seen.add(val)
            values.append(val)
        return EnumVariable(name=name, values=tuple(values))

    if var_type == "int":
        allowed = {"type", "min", "max", "min_inclusive", "max_inclusive"}
        unknown = set(raw.keys()) - allowed
        if unknown:
            raise DecisionTableError(
                f"Unknown keys in int variable `{name}`: {sorted(unknown)}.",
                f"Use only {sorted(allowed)} for integer variables.",
            )
        if "min" not in raw or "max" not in raw:
            raise DecisionTableError(
                f"Integer variable `{name}` requires bounded `min` and `max`.",
                f"Specify finite integer `min` and `max` on `variables.{name}`.",
            )
        min_val = _as_strict_int(raw["min"], f"variables.{name}.min")
        max_val = _as_strict_int(raw["max"], f"variables.{name}.max")
        min_inc = _as_strict_bool(raw.get("min_inclusive", True), f"variables.{name}.min_inclusive")
        max_inc = _as_strict_bool(raw.get("max_inclusive", True), f"variables.{name}.max_inclusive")
        var = IntVariable(
            name=name,
            min_val=min_val,
            max_val=max_val,
            min_inclusive=min_inc,
            max_inclusive=max_inc,
        )
        if var.effective_min > var.effective_max:
            raise DecisionTableError(
                f"Integer variable `{name}` domain is empty "
                f"(effective range {var.effective_min}..{var.effective_max}).",
                f"Adjust `min`/`max` or inclusivity flags on `variables.{name}`.",
            )
        return var

    if var_type == "real":
        allowed = {"type", "min", "max", "min_inclusive", "max_inclusive"}
        unknown = set(raw.keys()) - allowed
        if unknown:
            raise DecisionTableError(
                f"Unknown keys in real variable `{name}`: {sorted(unknown)}.",
                f"Use only {sorted(allowed)} for real variables.",
            )
        if "min" not in raw or "max" not in raw:
            raise DecisionTableError(
                f"Real variable `{name}` requires bounded `min` and `max`.",
                f"Specify finite numeric `min` and `max` on `variables.{name}`.",
            )
        min_frac = _as_fraction(raw["min"], f"variables.{name}.min")
        max_frac = _as_fraction(raw["max"], f"variables.{name}.max")
        min_inc = _as_strict_bool(raw.get("min_inclusive", True), f"variables.{name}.min_inclusive")
        max_inc = _as_strict_bool(raw.get("max_inclusive", True), f"variables.{name}.max_inclusive")
        if min_frac > max_frac or (min_frac == max_frac and not (min_inc and max_inc)):
            raise DecisionTableError(
                f"Real variable `{name}` domain is empty.",
                f"Adjust `min`/`max` or inclusivity flags on `variables.{name}`.",
            )
        return RealVariable(
            name=name,
            min_val=min_frac,
            max_val=max_frac,
            min_inclusive=min_inc,
            max_inclusive=max_inc,
        )

    raise DecisionTableError(
        f"Unsupported variable type `{var_type}` for `{name}`.",
        'Use one of `"bool"`, `"enum"`, `"int"`, or `"real"`.',
    )


def _parse_predicate(
    rule_id: str,
    var: VariableSpec,
    raw_pred: object,
) -> tuple[VariablePredicate, int]:
    ctx_prefix = f"rules[{rule_id}].when.{var.name}"
    if not isinstance(raw_pred, dict) or not raw_pred:
        raise DecisionTableError(
            f"{ctx_prefix} must be a non-empty predicate object.",
            f"Provide declarative operator keys (e.g. `eq`, `in`, `gte`) for {ctx_prefix}.",
        )

    node_count = 0

    if isinstance(var, BoolVariable):
        unknown = set(raw_pred.keys()) - _ALLOWED_BOOL_PRED_KEYS
        if unknown:
            raise DecisionTableError(
                f"Unsupported operators for bool variable `{var.name}` in `{rule_id}`: "
                f"{sorted(unknown)}.",
                "Use only `eq` or `ne` on boolean variables.",
            )
        eq_val = _as_strict_bool(raw_pred["eq"], f"{ctx_prefix}.eq") if "eq" in raw_pred else None
        ne_val = _as_strict_bool(raw_pred["ne"], f"{ctx_prefix}.ne") if "ne" in raw_pred else None
        node_count += len(raw_pred)
        return BoolPredicate(eq=eq_val, ne=ne_val), node_count

    if isinstance(var, EnumVariable):
        unknown = set(raw_pred.keys()) - _ALLOWED_ENUM_PRED_KEYS
        if unknown:
            raise DecisionTableError(
                f"Unsupported operators for enum variable `{var.name}` in `{rule_id}`: "
                f"{sorted(unknown)}.",
                "Use only `eq`, `ne`, `in`, or `not_in` on enum variables.",
            )
        allowed_set = set(var.values)

        def _check_enum_member(val: object, loc: str) -> str:
            s = _as_nonempty_str(val, loc)
            if s not in allowed_set:
                raise DecisionTableError(
                    f"{loc} value `{s}` is not in domain of enum `{var.name}` "
                    f"({list(var.values)}).",
                    f"Use only declared enum values for `{var.name}`.",
                )
            return s

        eq_s = _check_enum_member(raw_pred["eq"], f"{ctx_prefix}.eq") if "eq" in raw_pred else None
        ne_s = _check_enum_member(raw_pred["ne"], f"{ctx_prefix}.ne") if "ne" in raw_pred else None
        in_vals: tuple[str, ...] | None = None
        not_in_vals: tuple[str, ...] | None = None
        if "in" in raw_pred:
            raw_in = raw_pred["in"]
            if not isinstance(raw_in, list) or not raw_in:
                raise DecisionTableError(
                    f"{ctx_prefix}.in must be a non-empty list.",
                    f"Provide at least one enum value in `{ctx_prefix}.in`.",
                )
            if len(raw_in) > MAX_IN_LIST_ITEMS:
                raise DecisionTableError(
                    f"{ctx_prefix}.in exceeds max length ({MAX_IN_LIST_ITEMS}).",
                    f"Limit `{ctx_prefix}.in` to at most {MAX_IN_LIST_ITEMS} items.",
                )
            in_vals = tuple(
                _check_enum_member(item, f"{ctx_prefix}.in[{i}]") for i, item in enumerate(raw_in)
            )
            node_count += len(in_vals)
        if "not_in" in raw_pred:
            raw_not_in = raw_pred["not_in"]
            if not isinstance(raw_not_in, list) or not raw_not_in:
                raise DecisionTableError(
                    f"{ctx_prefix}.not_in must be a non-empty list.",
                    f"Provide at least one enum value in `{ctx_prefix}.not_in`.",
                )
            if len(raw_not_in) > MAX_IN_LIST_ITEMS:
                raise DecisionTableError(
                    f"{ctx_prefix}.not_in exceeds max length ({MAX_IN_LIST_ITEMS}).",
                    f"Limit `{ctx_prefix}.not_in` to at most {MAX_IN_LIST_ITEMS} items.",
                )
            not_in_vals = tuple(
                _check_enum_member(item, f"{ctx_prefix}.not_in[{i}]")
                for i, item in enumerate(raw_not_in)
            )
            node_count += len(not_in_vals)
        node_count += int(eq_s is not None) + int(ne_s is not None)
        return EnumPredicate(
            eq=eq_s, ne=ne_s, in_values=in_vals, not_in_values=not_in_vals
        ), node_count

    if isinstance(var, IntVariable):
        unknown = set(raw_pred.keys()) - _ALLOWED_NUMERIC_PRED_KEYS
        if unknown:
            raise DecisionTableError(
                f"Unsupported operators for int variable `{var.name}` in `{rule_id}`: "
                f"{sorted(unknown)}.",
                f"Use only {sorted(_ALLOWED_NUMERIC_PRED_KEYS)} on integer variables.",
            )
        eq_i = _as_strict_int(raw_pred["eq"], f"{ctx_prefix}.eq") if "eq" in raw_pred else None
        ne_i = _as_strict_int(raw_pred["ne"], f"{ctx_prefix}.ne") if "ne" in raw_pred else None
        lt_i = _as_strict_int(raw_pred["lt"], f"{ctx_prefix}.lt") if "lt" in raw_pred else None
        lte_i = _as_strict_int(raw_pred["lte"], f"{ctx_prefix}.lte") if "lte" in raw_pred else None
        gt_i = _as_strict_int(raw_pred["gt"], f"{ctx_prefix}.gt") if "gt" in raw_pred else None
        gte_i = _as_strict_int(raw_pred["gte"], f"{ctx_prefix}.gte") if "gte" in raw_pred else None

        in_i: tuple[int, ...] | None = None
        not_in_i: tuple[int, ...] | None = None
        if "in" in raw_pred:
            raw_in = raw_pred["in"]
            if not isinstance(raw_in, list) or not raw_in:
                raise DecisionTableError(
                    f"{ctx_prefix}.in must be a non-empty list.",
                    f"Provide at least one integer in `{ctx_prefix}.in`.",
                )
            if len(raw_in) > MAX_IN_LIST_ITEMS:
                raise DecisionTableError(
                    f"{ctx_prefix}.in exceeds max length ({MAX_IN_LIST_ITEMS}).",
                    f"Limit `{ctx_prefix}.in` to at most {MAX_IN_LIST_ITEMS} items.",
                )
            in_i = tuple(
                _as_strict_int(item, f"{ctx_prefix}.in[{i}]") for i, item in enumerate(raw_in)
            )
            node_count += len(in_i)
        if "not_in" in raw_pred:
            raw_not_in = raw_pred["not_in"]
            if not isinstance(raw_not_in, list) or not raw_not_in:
                raise DecisionTableError(
                    f"{ctx_prefix}.not_in must be a non-empty list.",
                    f"Provide at least one integer in `{ctx_prefix}.not_in`.",
                )
            if len(raw_not_in) > MAX_IN_LIST_ITEMS:
                raise DecisionTableError(
                    f"{ctx_prefix}.not_in exceeds max length ({MAX_IN_LIST_ITEMS}).",
                    f"Limit `{ctx_prefix}.not_in` to at most {MAX_IN_LIST_ITEMS} items.",
                )
            not_in_i = tuple(
                _as_strict_int(item, f"{ctx_prefix}.not_in[{i}]")
                for i, item in enumerate(raw_not_in)
            )
            node_count += len(not_in_i)
        node_count += sum(x is not None for x in (eq_i, ne_i, lt_i, lte_i, gt_i, gte_i))
        return IntPredicate(
            eq=eq_i,
            ne=ne_i,
            lt=lt_i,
            lte=lte_i,
            gt=gt_i,
            gte=gte_i,
            in_values=in_i,
            not_in_values=not_in_i,
        ), node_count

    # RealVariable
    unknown = set(raw_pred.keys()) - _ALLOWED_NUMERIC_PRED_KEYS
    if unknown:
        raise DecisionTableError(
            f"Unsupported operators for real variable `{var.name}` in `{rule_id}`: "
            f"{sorted(unknown)}.",
            f"Use only {sorted(_ALLOWED_NUMERIC_PRED_KEYS)} on real variables.",
        )
    eq_r = _as_fraction(raw_pred["eq"], f"{ctx_prefix}.eq") if "eq" in raw_pred else None
    ne_r = _as_fraction(raw_pred["ne"], f"{ctx_prefix}.ne") if "ne" in raw_pred else None
    lt_r = _as_fraction(raw_pred["lt"], f"{ctx_prefix}.lt") if "lt" in raw_pred else None
    lte_r = _as_fraction(raw_pred["lte"], f"{ctx_prefix}.lte") if "lte" in raw_pred else None
    gt_r = _as_fraction(raw_pred["gt"], f"{ctx_prefix}.gt") if "gt" in raw_pred else None
    gte_r = _as_fraction(raw_pred["gte"], f"{ctx_prefix}.gte") if "gte" in raw_pred else None

    in_r: tuple[Fraction, ...] | None = None
    not_in_r: tuple[Fraction, ...] | None = None
    if "in" in raw_pred:
        raw_in = raw_pred["in"]
        if not isinstance(raw_in, list) or not raw_in:
            raise DecisionTableError(
                f"{ctx_prefix}.in must be a non-empty list.",
                f"Provide at least one number in `{ctx_prefix}.in`.",
            )
        if len(raw_in) > MAX_IN_LIST_ITEMS:
            raise DecisionTableError(
                f"{ctx_prefix}.in exceeds max length ({MAX_IN_LIST_ITEMS}).",
                f"Limit `{ctx_prefix}.in` to at most {MAX_IN_LIST_ITEMS} items.",
            )
        in_r = tuple(_as_fraction(item, f"{ctx_prefix}.in[{i}]") for i, item in enumerate(raw_in))
        node_count += len(in_r)
    if "not_in" in raw_pred:
        raw_not_in = raw_pred["not_in"]
        if not isinstance(raw_not_in, list) or not raw_not_in:
            raise DecisionTableError(
                f"{ctx_prefix}.not_in must be a non-empty list.",
                f"Provide at least one number in `{ctx_prefix}.not_in`.",
            )
        if len(raw_not_in) > MAX_IN_LIST_ITEMS:
            raise DecisionTableError(
                f"{ctx_prefix}.not_in exceeds max length ({MAX_IN_LIST_ITEMS}).",
                f"Limit `{ctx_prefix}.not_in` to at most {MAX_IN_LIST_ITEMS} items.",
            )
        not_in_r = tuple(
            _as_fraction(item, f"{ctx_prefix}.not_in[{i}]") for i, item in enumerate(raw_not_in)
        )
        node_count += len(not_in_r)
    node_count += sum(x is not None for x in (eq_r, ne_r, lt_r, lte_r, gt_r, gte_r))
    return RealPredicate(
        eq=eq_r,
        ne=ne_r,
        lt=lt_r,
        lte=lte_r,
        gt=gt_r,
        gte=gte_r,
        in_values=in_r,
        not_in_values=not_in_r,
    ), node_count


def parse_decision_table_json(raw_json: str) -> DecisionTableSpec:
    """Strictly parse and validate a declarative decision table JSON string."""
    if not isinstance(raw_json, str) or not raw_json.strip():
        raise DecisionTableError(
            "Decision table JSON input must be a non-empty string.",
            "Provide a valid JSON object containing `variables` and `rules`.",
        )

    encoded_len = len(raw_json.encode("utf-8"))
    if encoded_len > MAX_INPUT_BYTES:
        raise DecisionTableError(
            f"Decision table input size ({encoded_len} bytes) exceeds limit "
            f"({MAX_INPUT_BYTES} bytes).",
            f"Reduce the decision table JSON size to at most {MAX_INPUT_BYTES} bytes.",
        )

    _prescan_json_depth(raw_json, MAX_JSON_DEPTH)

    try:
        parsed = json.loads(
            raw_json,
            parse_constant=_reject_json_constant,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except DecisionTableError:
        raise
    except RecursionError as exc:
        raise DecisionTableError(
            f"JSON nesting depth exceeds maximum allowed depth ({MAX_JSON_DEPTH}).",
            f"Flatten the decision table JSON to at most {MAX_JSON_DEPTH} nesting levels.",
        ) from exc
    except json.JSONDecodeError as exc:
        raise DecisionTableError(
            f"Invalid JSON syntax at line {exc.lineno}, column {exc.colno}: {exc.msg}.",
            "Fix the JSON syntax error and re-run validation.",
        ) from exc

    _enforce_max_json_depth(parsed, MAX_JSON_DEPTH)

    if not isinstance(parsed, dict):
        raise DecisionTableError(
            "Decision table root must be a JSON object.",
            'Wrap the schema in a JSON object with `"variables"` and `"rules"`.',
        )

    unknown_top = set(parsed.keys()) - _ALLOWED_TOP_LEVEL_KEYS
    if unknown_top:
        raise DecisionTableError(
            f"Unknown top-level keys in decision table: {sorted(unknown_top)}.",
            f"Use only allowed top-level keys: {sorted(_ALLOWED_TOP_LEVEL_KEYS)}.",
        )

    raw_policy = parsed.get("match_policy", "exclusive")
    if raw_policy not in ("exclusive", "first_match"):
        raise DecisionTableError(
            f"Invalid `match_policy` value `{raw_policy}`.",
            'Set `match_policy` to `"exclusive"` or `"first_match"`.',
        )
    match_policy: MatchPolicy = "exclusive" if raw_policy == "exclusive" else "first_match"

    name = (
        _as_nonempty_str(parsed["name"], "name", max_len=MAX_METADATA_TEXT_LEN)
        if "name" in parsed
        else None
    )
    description = (
        _as_nonempty_str(parsed["description"], "description", max_len=MAX_METADATA_TEXT_LEN)
        if "description" in parsed
        else None
    )

    raw_vars = parsed.get("variables")
    if not isinstance(raw_vars, dict) or not raw_vars:
        raise DecisionTableError(
            "`variables` must be a non-empty JSON object.",
            "Declare at least one input variable under `variables`.",
        )
    if len(raw_vars) > MAX_VARIABLES:
        raise DecisionTableError(
            f"Variable count ({len(raw_vars)}) exceeds maximum allowed ({MAX_VARIABLES}).",
            f"Reduce the number of variables to at most {MAX_VARIABLES}.",
        )

    variables: list[VariableSpec] = []
    variable_map: dict[str, VariableSpec] = {}
    for var_name, var_def in raw_vars.items():
        var_spec = _parse_variable(str(var_name), var_def)
        variables.append(var_spec)
        variable_map[var_spec.name] = var_spec

    raw_rules = parsed.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise DecisionTableError(
            "`rules` must be a non-empty JSON array.",
            "Declare at least one rule under `rules`.",
        )
    if len(raw_rules) > MAX_RULES:
        raise DecisionTableError(
            f"Rule count ({len(raw_rules)}) exceeds maximum allowed ({MAX_RULES}).",
            f"Split or simplify the table to at most {MAX_RULES} rules.",
        )

    rules: list[DecisionRule] = []
    seen_rule_ids: set[str] = set()
    total_predicate_nodes = 0

    for idx, raw_rule in enumerate(raw_rules):
        if not isinstance(raw_rule, dict):
            raise DecisionTableError(
                f"rules[{idx}] must be a JSON object.",
                f'Define rules[{idx}] with `"id"`, `"when"`, and `"then"`.',
            )
        unknown_rule_keys = set(raw_rule.keys()) - _ALLOWED_RULE_KEYS
        if unknown_rule_keys:
            raise DecisionTableError(
                f"Unknown keys in rules[{idx}]: {sorted(unknown_rule_keys)}.",
                'Use only `"id"`, `"when"`, and `"then"` in each rule.',
            )
        if "id" not in raw_rule or "when" not in raw_rule or "then" not in raw_rule:
            raise DecisionTableError(
                f"rules[{idx}] must specify `id`, `when`, and `then`.",
                f"Add the missing required fields to rules[{idx}].",
            )

        rule_id = _as_nonempty_str(raw_rule["id"], f"rules[{idx}].id")
        if rule_id in seen_rule_ids:
            raise DecisionTableError(
                f"Duplicate rule id `{rule_id}`.",
                f"Give every rule a unique `id` (duplicate: `{rule_id}`).",
            )
        seen_rule_ids.add(rule_id)

        raw_when = raw_rule["when"]
        if not isinstance(raw_when, dict):
            raise DecisionTableError(
                f"rules[{rule_id}].when must be a JSON object.",
                f"Provide a variable-to-predicate mapping for rules[{rule_id}].when.",
            )

        predicates: dict[str, VariablePredicate] = {}
        for cond_var, raw_pred in raw_when.items():
            var_key = str(cond_var)
            if var_key not in variable_map:
                raise DecisionTableError(
                    f"Rule `{rule_id}` references undeclared variable `{var_key}`.",
                    f"Declare `{var_key}` in `variables` or fix the variable name in `{rule_id}`.",
                )
            pred, pred_nodes = _parse_predicate(rule_id, variable_map[var_key], raw_pred)
            total_predicate_nodes += pred_nodes
            if total_predicate_nodes > MAX_PREDICATE_NODES:
                raise DecisionTableError(
                    f"Total predicate complexity ({total_predicate_nodes}) exceeds limit "
                    f"({MAX_PREDICATE_NODES}).",
                    f"Simplify rule predicates to at most {MAX_PREDICATE_NODES} total nodes.",
                )
            predicates[var_key] = pred

        raw_then = raw_rule["then"]
        canonical_then = _canonical_then_key(raw_then)
        normalized_then = _normalize_then_value(raw_then)
        rules.append(
            DecisionRule(
                rule_id=rule_id,
                predicates=predicates,
                then_value=normalized_then,
                canonical_then=canonical_then,
            )
        )

    return DecisionTableSpec(
        match_policy=match_policy,
        variables=tuple(variables),
        variable_map=variable_map,
        rules=tuple(rules),
        name=name,
        description=description,
    )


def _validate_safe_table_path(cwd: str | Path, table_path: str) -> Path:
    if isinstance(cwd, str) and not cwd.strip():
        raise DecisionTableError(
            "`cwd` must be a non-empty workspace directory path when `table_path` is provided.",
            "Pass the target workspace directory in `cwd`.",
        )
    try:
        resolved_root = Path(cwd).resolve(strict=True)
    except OSError as exc:
        raise DecisionTableError(
            f"Workspace `cwd` does not exist or is inaccessible: {exc}",
            "Provide an existing workspace directory path in `cwd`.",
        ) from exc
    if not resolved_root.is_dir():
        raise DecisionTableError(
            f"Workspace `cwd` is not a directory: `{cwd}`.",
            "Provide a directory path in `cwd`.",
        )

    if not isinstance(table_path, str) or not table_path.strip():
        raise DecisionTableError(
            "`table_path` must be a non-empty workspace-relative JSON file path.",
            "Provide a relative `.json` file path inside `cwd`.",
        )
    if "\x00" in table_path or "\n" in table_path or "\r" in table_path:
        raise DecisionTableError(
            f"Invalid control character in `table_path`: {table_path!r}.",
            "Remove control characters from `table_path`.",
        )
    cleaned = table_path.strip()
    if cleaned.startswith(("/", "~", "-")):
        raise DecisionTableError(
            f"`table_path` must be workspace-relative without leading '/', '~', or '-': "
            f"{cleaned!r}.",
            "Pass a workspace-relative path such as `specs/pricing.json`.",
        )

    rel_path = Path(cleaned)
    if ".." in rel_path.parts:
        raise DecisionTableError(
            f"Path traversal (`..`) is forbidden in `table_path`: {cleaned!r}.",
            "Use a workspace-relative path without `..`.",
        )
    if ".git" in rel_path.parts:
        raise DecisionTableError(
            f"Reading inside `.git` metadata is forbidden: {cleaned!r}.",
            "Point `table_path` to a decision table JSON file outside `.git`.",
        )
    if rel_path.suffix.lower() != ".json":
        raise DecisionTableError(
            f"`table_path` must reference a `.json` file (got `{cleaned}`).",
            "Save the decision table as a `.json` file inside the workspace.",
        )

    lowered_name = rel_path.name.lower()
    for pattern in _FORBIDDEN_FILE_PATTERNS:
        if fnmatch.fnmatch(lowered_name, pattern):
            raise DecisionTableError(
                f"Refused potential secret file `{cleaned}` (matched pattern `{pattern}`).",
                "Store decision tables under a non-secret filename.",
            )

    # Check every intermediate component and the target itself for symlinks / workspace escapes.
    current = resolved_root
    for part in rel_path.parts:
        current = current / part
        try:
            st = current.lstat()
        except OSError as exc:
            raise DecisionTableError(
                f"Decision table file `{cleaned}` does not exist or is inaccessible: {exc}",
                "Verify `table_path` exists inside `cwd`.",
            ) from exc
        if stat.S_ISLNK(st.st_mode):
            raise DecisionTableError(
                f"Symlinks are forbidden in `table_path`: `{cleaned}`.",
                "Use a regular non-symlink `.json` file inside the workspace.",
            )

    try:
        resolved_target = current.resolve(strict=True)
    except OSError as exc:
        raise DecisionTableError(
            f"Failed to resolve `table_path` `{cleaned}`: {exc}",
            "Verify the target file exists and is readable.",
        ) from exc

    if not resolved_target.is_relative_to(resolved_root):
        raise DecisionTableError(
            f"`table_path` escapes workspace root: `{cleaned}`.",
            "Keep decision table files strictly inside `cwd`.",
        )

    try:
        target_stat = resolved_target.lstat()
    except OSError as exc:
        raise DecisionTableError(
            f"Failed to stat `table_path` `{cleaned}`: {exc}",
            "Verify file permissions on `table_path`.",
        ) from exc

    if stat.S_ISLNK(target_stat.st_mode) or not stat.S_ISREG(target_stat.st_mode):
        raise DecisionTableError(
            f"`table_path` must be a regular file (special files/directories/symlinks rejected): "
            f"`{cleaned}`.",
            "Provide a regular `.json` file path.",
        )

    if target_stat.st_size > MAX_INPUT_BYTES:
        raise DecisionTableError(
            f"`table_path` size ({target_stat.st_size} bytes) exceeds limit "
            f"({MAX_INPUT_BYTES} bytes).",
            f"Reduce the decision table JSON file to at most {MAX_INPUT_BYTES} bytes.",
        )

    return resolved_target


def load_decision_table_file(cwd: str | Path, table_path: str) -> DecisionTableSpec:
    """Safely read and validate a decision table `.json` file inside `cwd`."""
    resolved_target = _validate_safe_table_path(cwd, table_path)
    try:
        with resolved_target.open("rb") as handle:
            fd_stat = os.fstat(handle.fileno())
            if not stat.S_ISREG(fd_stat.st_mode):
                raise DecisionTableError(
                    f"`table_path` is not a regular file: `{table_path}`.",
                    "Provide a regular `.json` file path.",
                )
            if fd_stat.st_size > MAX_INPUT_BYTES:
                raise DecisionTableError(
                    f"`table_path` size ({fd_stat.st_size} bytes) exceeds limit "
                    f"({MAX_INPUT_BYTES} bytes).",
                    f"Reduce the decision table JSON file to at most {MAX_INPUT_BYTES} bytes.",
                )
            raw_bytes = handle.read(MAX_INPUT_BYTES + 1)
    except DecisionTableError:
        raise
    except OSError as exc:
        raise DecisionTableError(
            f"Failed to read `{table_path}`: {exc}",
            "Check file permissions and retry.",
        ) from exc

    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise DecisionTableError(
            f"`table_path` exceeded maximum allowed size ({MAX_INPUT_BYTES} bytes) while reading.",
            f"Reduce the decision table JSON file to at most {MAX_INPUT_BYTES} bytes.",
        )

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecisionTableError(
            f"`table_path` is not valid UTF-8 text: {exc}",
            "Save the decision table JSON file as UTF-8.",
        ) from exc

    return parse_decision_table_json(raw_text)


def format_exact_value(value: bool | str | int | Fraction) -> object:
    """Convert a domain value into an exact JSON-serializable representation."""
    if isinstance(value, Fraction):
        if value.denominator == 1:
            return value.numerator
        # Check whether denominator is of form 2^a * 5^b (terminating decimal).
        denom = value.denominator
        twos = 0
        while denom % 2 == 0:
            denom //= 2
            twos += 1
        fives = 0
        while denom % 5 == 0:
            denom //= 5
            fives += 1
        if denom == 1:
            scale = max(twos, fives)
            if scale <= 20:
                factor_2 = 5 ** (scale - fives) if scale > fives else 1
                factor_5 = 2 ** (scale - twos) if scale > twos else 1
                scaled_num = value.numerator * factor_2 * factor_5
                sign = "-" if scaled_num < 0 else ""
                digits = str(abs(scaled_num)).rjust(scale + 1, "0")
                int_part = digits[:-scale]
                frac_part = digits[-scale:].rstrip("0")
                return f"{sign}{int_part}.{frac_part}" if frac_part else f"{sign}{int_part}"
        return f"{value.numerator}/{value.denominator}"
    return value


def format_assignment(assignment: dict[str, bool | str | int | Fraction]) -> dict[str, object]:
    """Convert a full variable assignment dict into JSON-serializable exact values."""
    return {k: format_exact_value(v) for k, v in sorted(assignment.items())}


def format_then_for_json(value: object) -> object:
    """Convert normalized `then` values (including Decimal) into JSON-serializable objects."""
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, dict):
        return {str(k): format_then_for_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [format_then_for_json(item) for item in value]
    return value


def format_predicates_summary(variables: Sequence[VariableSpec]) -> str:
    return ", ".join(f"{v.name}:{v.kind}" for v in variables)
