"""Whole-identifier replacement that leaves every other byte untouched."""

from __future__ import annotations

import io
import keyword
import re
import tokenize
from typing import Iterable

PRIVATE_NAME = re.compile(r"^_(?!_)[A-Za-z][A-Za-z0-9_]*$")
WORD = re.compile(r"(?<![A-Za-z0-9_])(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_])")


class ReplaceError(ValueError):
    pass


def is_private(name: str) -> bool:
    return PRIVATE_NAME.match(name) is not None


def replace_names(source: bytes, mapping: dict[str, str]) -> bytes:
    """Replace NAME tokens whose text is a mapping key. Strings and comments stay."""
    if not source or not mapping:
        return source
    try:
        tokens = list(tokenize.tokenize(io.BytesIO(source).readline))
    except tokenize.TokenError as exc:
        raise ReplaceError(f"tokenizer rejected source: {exc}") from exc

    encoding = "utf-8"
    for tok in tokens:
        if tok.type == tokenize.ENCODING:
            encoding = tok.string or "utf-8"
            break
    try:
        text = source.decode(encoding)
    except UnicodeError as exc:
        raise ReplaceError(f"source is not {encoding}: {exc}") from exc

    edits: dict[int, list[tuple[int, int, str]]] = {}
    for tok in tokens:
        if tok.type != tokenize.NAME or tok.string not in mapping:
            continue
        if keyword.iskeyword(tok.string):
            continue
        edits.setdefault(tok.start[0] - 1, []).append((tok.start[1], tok.end[1], mapping[tok.string]))
    if not edits:
        return source

    lines = text.splitlines(keepends=True)
    if text and not text.endswith(("\n", "\r")) and len(lines) == text.count("\n") + text.count("\r\n"):
        # splitlines already kept the last non-terminated line; nothing to add.
        pass
    for line_i, spans in edits.items():
        if line_i < 0 or line_i >= len(lines):
            raise ReplaceError(f"token line {line_i + 1} is outside the file")
        line = lines[line_i]
        for start, end, new in sorted(spans, key=lambda item: item[0], reverse=True):
            if line[start:end] not in mapping:
                raise ReplaceError(
                    f"token span {line[start:end]!r} at line {line_i + 1}:{start} "
                    f"does not match a mapping key"
                )
            line = line[:start] + new + line[end:]
        lines[line_i] = line
    return "".join(lines).encode(encoding)


def compose_identifier(old: str, noun: str) -> str:
    """Swap one noun slot for ``noun``, preserving leading underscores and style.

    Both arms call this with their own noun, so token structure matches.
    Snake_case stays snake_case. A single CamelCase stem stays CamelCase.
    """
    if not noun.isidentifier() or keyword.iskeyword(noun):
        raise ReplaceError(f"noun {noun!r} is not a usable identifier token")
    underscores = len(old) - len(old.lstrip("_"))
    stem = old[underscores:]
    if not stem:
        raise ReplaceError(f"cannot compose a rename for {old!r}")

    from repair_study.mutation_engine.lexicon import ORDINARY_TOKENS

    if "_" in stem or stem[:1].islower():
        parts = stem.split("_")
        index = _replaceable_index(parts, ORDINARY_TOKENS)
        if index is None:
            parts.append(noun)
        else:
            parts[index] = noun
        new_stem = "_".join(parts)
    else:
        parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+", stem) or [stem]
        index = _replaceable_index(parts, ORDINARY_TOKENS)
        if index is None:
            parts.append(noun[:1].upper() + noun[1:])
        else:
            segment = parts[index]
            parts[index] = noun[:1].upper() + noun[1:] if segment[:1].isupper() else noun
        new_stem = "".join(parts)
    return "_" * underscores + new_stem


def _replaceable_index(parts: list[str], ordinary: Iterable[str]) -> int | None:
    ordinary_set = {token.lower() for token in ordinary}
    for index in range(len(parts) - 1, -1, -1):
        if parts[index] and parts[index].lower() not in ordinary_set:
            return index
    return None


def token_count(identifier: str) -> int:
    stem = identifier.lstrip("_")
    if "_" in stem:
        return len([part for part in stem.split("_") if part])
    return 1
