#!/usr/bin/env python3
"""Build self-contained single-file C submissions from the modular DNS lab sources.

Usage:
    python3 make_standalone.py /path/to/current/sources /path/to/output

No C logic is altered. Local project #include directives are expanded into the
resulting .c file. System #include directives are kept unchanged.
"""

from pathlib import Path
import re
import sys

PROJECT_INCLUDE = re.compile(r'^\s*#\s*include\s+"([^"\n]+)"\s*(?:/\*.*\*/\s*)?(?://.*)?$')
MODULES = {
    "attacker_client.c": ("dns_protocol.c", "dns_communications.c", "prng_analysis.c"),
    "attacker_server.c": ("dns_protocol.c",),
}


def expand_local_includes(source_name: str, root: Path, stack: tuple[str, ...] = ()) -> str:
    if source_name in stack:
        raise ValueError(f"Recursive local includes: {' -> '.join((*stack, source_name))}")
    source = root / source_name
    if not source.is_file():
        raise FileNotFoundError(f"Missing source file: {source}")
    parts = [f"\n/* === BEGIN {source_name} === */\n"]
    for line in source.read_text(encoding="utf-8-sig").splitlines(keepends=True):
        match = PROJECT_INCLUDE.match(line.rstrip("\r\n"))
        if match:
            child = match.group(1)
            if not (root / child).is_file():
                raise FileNotFoundError(f"In {source_name}: missing local include {child}")
            parts.append(expand_local_includes(child, root, (*stack, source_name)))
        else:
            parts.append(line)
            if not line.endswith(("\r", "\n")):
                parts.append("\n")
    parts.append(f"\n/* === END {source_name} === */\n")
    return "".join(parts)


def build_main(main_name: str, root: Path) -> str:
    source = (root / main_name).read_text(encoding="utf-8-sig")
    lines = source.splitlines(keepends=True)
    # Remove old development-style .c includes; the generated unit will add
    # each module once, regardless of whether the current main included it.
    lines = [line for line in lines if not (
        (m := PROJECT_INCLUDE.match(line.rstrip("\r\n"))) and m.group(1).endswith(".c")
    )]
    # Put module implementations after the last project-header include, where
    # existing single-translation-unit development builds placed them.
    header_positions = [i for i, line in enumerate(lines) if (
        (m := PROJECT_INCLUDE.match(line.rstrip("\r\n"))) and m.group(1).endswith(".h")
    )]
    if not header_positions:
        raise ValueError(f"Could not find project headers in {main_name}")
    position = max(header_positions) + 1
    additions = [f'\n#include "{module}"\n' for module in MODULES[main_name]]
    lines[position:position] = additions

    # Recurse on the synthesized main (not on the stale original file).
    result = [f"/* Auto-bundled from {main_name}; do not edit this generated file. */\n"]
    generated_source = "".join(lines)
    for line in generated_source.splitlines(keepends=True):
        match = PROJECT_INCLUDE.match(line.rstrip("\r\n"))
        if match:
            child = match.group(1)
            result.append(expand_local_includes(child, root, (main_name,)))
        else:
            result.append(line)
            if not line.endswith(("\n", "\r")):
                result.append("\n")
    output = "".join(result)
    if main_name == "attacker_client.c":
        # LAB_EXPECTED_IP_BYTES is declared in lab_config.h for the server,
        # but the client never uses it. With -Werror the generated single
        # translation unit otherwise fails on -Wunused-const-variable.
        declaration = re.compile(
            r"^[ \t]*static[ \t]+const[ \t]+uint8_t[ \t]+LAB_EXPECTED_IP_BYTES"
            r"[ \t]*\[[ \t]*4[ \t]*\][ \t]*=[ \t]*"
            r"\{[ \t]*192[ \t]*,[ \t]*168[ \t]*,[ \t]*1[ \t]*,[ \t]*66[ \t]*\}"
            r"[ \t]*;[ \t]*$", re.MULTILINE
        )
        without_declaration = declaration.sub("", output)
        if not re.search(r"\bLAB_EXPECTED_IP_BYTES\b", without_declaration):
            output = without_declaration
    if PROJECT_INCLUDE.search(output):
        raise ValueError(f"Unexpected unresolved local include in {main_name}")
    return output


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: python3 make_standalone.py CURRENT_SOURCE_DIR OUTPUT_DIR", file=sys.stderr)
        return 2
    root = Path(sys.argv[1]).expanduser().resolve()
    out = Path(sys.argv[2]).expanduser().resolve()
    if not root.is_dir():
        print(f"Source directory does not exist: {root}", file=sys.stderr)
        return 2
    try:
        # Build both in memory before writing either, so missing dependencies
        # cannot leave behind a misleading half-updated submission.
        outputs = {name: build_main(name, root) for name in MODULES}
        out.mkdir(parents=True, exist_ok=True)
        for name, content in outputs.items():
            target = out / name
            target.write_text(content, encoding="utf-8")
            print(f"Generated {target} ({len(content)} bytes)")
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
