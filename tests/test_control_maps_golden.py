"""The whole mapping, one line per `Result(...)` in the code: module, id, the controls it names. A new check, or a check that
starts to speak for another control, shows up here as a diff somebody has to read. Rewrite after reading it:
    .venv/bin/python tests/test_control_maps_golden.py --write
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "golden" / "control_maps.tsv"


def _text(node) -> str:
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{" + ast.unparse(v.value) + "}" for v in node.values)
    return "<" + ast.unparse(node) + ">"


def rows() -> list:
    out = set()
    for f in sorted((ROOT / "judged").rglob("*.py")):
        for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if not (isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) == "Result" and n.args):
                continue
            maps = n.args[4] if len(n.args) > 4 else next((k.value for k in n.keywords if k.arg == "maps"), None)
            out.add(f"{f.relative_to(ROOT).as_posix()}\t{_text(n.args[0])}\t{ast.unparse(maps) if maps is not None else '-'}")
    return sorted(out)


def test_the_mapping_is_the_one_somebody_read():
    want = GOLDEN.read_text(encoding="utf-8").splitlines()
    have = rows()
    gone, new = sorted(set(want) - set(have)), sorted(set(have) - set(want))
    assert not (gone or new), "mapping changed; read it, then run this file with --write\n" + "\n".join([f"- {x}" for x in gone] + [f"+ {x}" for x in new])


if __name__ == "__main__" and "--write" in sys.argv:
    GOLDEN.parent.mkdir(exist_ok=True)
    GOLDEN.write_text("\n".join(rows()) + "\n", encoding="utf-8")
    print(f"{len(rows())} rows written to {GOLDEN}")
