import ast
import subprocess
import sys
import time
from fractions import Fraction
from pathlib import Path

import z3

REPO_ROOT = Path(__file__).resolve().parents[1]
Z3_STUB_PATH = REPO_ROOT / "typings" / "z3" / "__init__.pyi"


def _add_pigeonhole_problem(solver: z3.Solver, ctx: z3.Context, holes: int) -> None:
    """Encode the propositional pigeonhole principle (holes + 1 pigeons in `holes` holes).

    Pure propositional SAT is decidable (never incomplete), making timeout behavior
    independent of nonlinear arithmetic heuristics across Z3 versions.
    """
    pigeons = holes + 1
    placed = [[z3.Bool(f"p_{i}_{j}", ctx=ctx) for j in range(holes)] for i in range(pigeons)]
    for i in range(pigeons):
        solver.add(z3.Or(placed[i][0], *placed[i][1:]))
    for j in range(holes):
        for i1 in range(pigeons):
            for i2 in range(i1 + 1, pigeons):
                solver.add(z3.Or(z3.Not(placed[i1][j]), z3.Not(placed[i2][j])))


def test_z3_basic_int_real_bool_solving_with_isolated_context() -> None:
    version = z3.get_version_string()
    assert isinstance(version, str)
    assert version.count(".") >= 1

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 2_000)
    solver.set("random_seed", 0)

    x = z3.Int("x", ctx=ctx)
    y = z3.Real("y", ctx=ctx)
    flag = z3.Bool("flag", ctx=ctx)

    q_low = z3.Q(1, 3, ctx=ctx)
    q_high = z3.RealVal("2/3", ctx=ctx)
    zero = z3.IntVal(0, ctx=ctx)
    truth = z3.BoolVal(True, ctx=ctx)
    assert isinstance(q_low, z3.RatNumRef)
    assert isinstance(q_high, z3.RatNumRef)
    assert isinstance(zero, z3.IntNumRef)

    # Verify unary And/Or preserve the isolated context.
    solver.add(z3.And(x >= zero))
    solver.add(z3.Or(x < 10))
    solver.add(
        z3.And(
            z3.Not(z3.Distinct(x, z3.IntVal(7, ctx=ctx))),
            y > q_low,
            y <= q_high,
            z3.Or(z3.Not(flag), z3.Not(truth)),
        )
    )

    assert solver.check() == z3.sat
    model = solver.model()

    x_val = model.evaluate(x, model_completion=True)
    y_val = model.evaluate(y, model_completion=True)
    flag_val = model.evaluate(flag, model_completion=True)

    assert z3.is_int_value(x_val)
    assert x_val.as_long() == 7

    assert z3.is_rational_value(y_val)
    y_frac = y_val.as_fraction()
    assert Fraction(1, 3) < y_frac <= Fraction(2, 3)
    assert y_val.denominator_as_long() > 0
    assert Fraction(y_val.numerator_as_long(), y_val.denominator_as_long()) == y_frac

    assert z3.is_false(flag_val)
    assert not z3.is_true(flag_val)

    # Verify push/pop isolation and unsat detection.
    solver.push()
    solver.add(x > 10)
    assert solver.check() == z3.unsat
    solver.pop()
    assert solver.check() == z3.sat


def test_z3_solver_timeout_returns_unknown_without_hanging() -> None:
    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 1)
    solver.set("random_seed", 0)
    _add_pigeonhole_problem(solver, ctx, holes=13)

    started = time.monotonic()
    result = solver.check()
    elapsed = time.monotonic() - started

    assert elapsed < 5.0, f"Z3 timeout took unexpectedly long: {elapsed:.2f}s"
    assert result == z3.unknown
    reason = solver.reason_unknown().lower()
    assert any(token in reason for token in ("timeout", "canceled")), (
        f"Unexpected reason_unknown: {reason!r}"
    )


def test_z3_import_and_solve_emit_nothing_to_stdout() -> None:
    script = (
        "import z3\n"
        "ctx = z3.Context()\n"
        "s = z3.Solver(ctx=ctx)\n"
        "s.set('timeout', 1000)\n"
        "s.set('random_seed', 0)\n"
        "x = z3.Int('x', ctx=ctx)\n"
        "y = z3.Real('y', ctx=ctx)\n"
        "s.add(x >= 1, x <= 3, y > z3.Q(1, 2, ctx=ctx), y < z3.Q(3, 2, ctx=ctx))\n"
        "assert s.check() == z3.sat\n"
        "_ = s.model().evaluate(x, model_completion=True)\n"
        "s.push()\n"
        "s.add(x > 10)\n"
        "assert s.check() == z3.unsat\n"
        "s.pop()\n"
        "s2 = z3.Solver(ctx=ctx)\n"
        "s2.set('timeout', 1)\n"
        "s2.set('random_seed', 0)\n"
        "holes = 13\n"
        "p = [[z3.Bool(f'p_{i}_{j}', ctx=ctx) for j in range(holes)] for i in range(holes + 1)]\n"
        "for i in range(holes + 1):\n"
        "    s2.add(z3.Or(p[i][0], *p[i][1:]))\n"
        "for j in range(holes):\n"
        "    for i1 in range(holes + 1):\n"
        "        for i2 in range(i1 + 1, holes + 1):\n"
        "            s2.add(z3.Or(z3.Not(p[i1][j]), z3.Not(p[i2][j])))\n"
        "assert s2.check() == z3.unknown\n"
    )

    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )

    assert completed.returncode == 0, f"z3 subprocess failed:\n{completed.stderr}"
    assert completed.stdout == "", f"Unexpected stdout from z3: {completed.stdout!r}"


def test_z3_stub_symbols_match_runtime_module() -> None:
    assert Z3_STUB_PATH.is_file(), f"Missing Z3 stub at {Z3_STUB_PATH}"
    tree = ast.parse(Z3_STUB_PATH.read_text(encoding="utf-8"), filename=str(Z3_STUB_PATH))

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            runtime_cls = getattr(z3, node.name, None)
            assert isinstance(runtime_cls, type), f"z3.{node.name} is not a class at runtime"
            for member in node.body:
                if isinstance(member, ast.FunctionDef):
                    assert hasattr(runtime_cls, member.name), (
                        f"z3.{node.name}.{member.name} missing at runtime"
                    )
        elif isinstance(node, ast.FunctionDef):
            runtime_fn = getattr(z3, node.name, None)
            assert callable(runtime_fn), f"z3.{node.name} is not callable at runtime"
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            assert hasattr(z3, node.target.id), f"z3.{node.target.id} missing at runtime"

    # Verify tightened stub arity/positional-only contracts in typings/z3/__init__.pyi.
    funcs_by_name = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    assert len(funcs_by_name["And"].args.posonlyargs) == 1
    assert len(funcs_by_name["Or"].args.posonlyargs) == 1
    assert len(funcs_by_name["Distinct"].args.posonlyargs) == 2

    classes_by_name = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    solver_methods = {
        m.name: m for m in classes_by_name["Solver"].body if isinstance(m, ast.FunctionDef)
    }
    # posonlyargs includes `self`, `key`, `value`.
    assert len(solver_methods["set"].args.posonlyargs) == 3
