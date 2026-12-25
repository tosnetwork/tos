# Copyright (c) 2026, TOS Blockchain Teams
# SPDX-License-Identifier: LGPL-2.0-or-later
"""Functions of a FunC contract as C++ text, for the proofs over the contract.

FunC reads like C. What differs is rewritten one for one, and nothing is left out: comments, the
name of the integer type, `value~method()`, names that end in a question mark, results of several values and
constants given in assembly. What is not known here ends the run.
"""

from __future__ import annotations

import re

TYPES = {"int": "num", "cell": "cell", "slice": "slice", "tuple": "tuple"}
NAMES = rf"(?:\s*(?:(?:{'|'.join(TYPES)})\s+)?\w+\s*,?)+"
SEVERAL = re.compile(rf"(?<=[;{{}}])(\s*)[(\[]({NAMES})[)\]]\s*=\s*([^;]*);")
CONSTANT = re.compile(r'^int (\w+)\(\) asm "(\d+) PUSHINT";', re.M)


class NotKnown(Exception):
    pass


def plain(text: str) -> str:
    return re.sub(r";;[^\n]*", "", text)


def constant(text: str, name: str) -> str:
    found = [value for known, value in CONSTANT.findall(plain(text)) if known == name]
    if len(found) != 1:
        raise NotKnown(f"one constant {name}")
    return f"num {name}() {{\n  return {found[0]};\n}}\n"


def results(match: re.Match[str]) -> str:
    """`(int a, b, _) = f();` as declarations and one assignment each, in order."""
    space, names, value = match.groups()
    declared, assigned = "", ""
    for index, item in enumerate(names.split(",")):
        words = item.split()
        if len(words) == 2:
            declared += f"{TYPES[words[0]]} {words[1]}; "
        if words[-1] != "_":
            assigned += f" {words[-1]} = got_.v{index};"
    return f"{space}{declared}{{ auto got_ = {value};{assigned} }}"


def large(match: re.Match[str]) -> str:
    """A number that is no literal of C++, from its halves."""
    high, low = divmod(int(match[0]), 1 << 62)
    return f"(static_cast<num>({high}) * (static_cast<num>(1) << 62) + {low})"


def function(text: str, name: str) -> str:
    text = plain(text)
    heads = list(
        re.finditer(
            rf"^(\([^()]*\)|\w+)\s+{name}\(([^()]*)\)((?:\s+(?:impure|inline|inline_ref|method_id))*)\s*\{{",
            text,
            re.M,
        )
    )
    if len(heads) != 1:
        raise NotKnown(f"one function {name}")
    head = heads[0]
    stop = text.index("\n}", head.end())
    body = text[head.end() : stop]
    kinds = [kind for kind in re.split(r"[\s,()]+", head[1]) if kind]
    before = ""
    if head[1].startswith("("):
        if kinds:
            fields = " ".join(f"{TYPES[kind]} v{index};" for index, kind in enumerate(kinds))
            before = f"struct {name}_results {{ {fields} }};\n"
            result = f"{name}_results"
            body = re.sub(r"\breturn \(((?:[^();]|\([^()]*\))*)\);", r"return {\1};", body)
        else:
            result = "void"
            body = body.replace("return ();", "return;")
    else:
        result = TYPES[kinds[0]]
    if result == "void" and "impure" not in head[3].split():
        # The compiler leaves out a call of it.
        raise NotKnown(f"{name} is not impure")
    body = SEVERAL.sub(results, "{" + body)[1:]
    whole = f"{result} {name}({head[2]}) {{{body}\n}}\n"
    whole = re.sub(r"(\w)\?(?=[\s(),;])", r"\1_q", whole).replace("~", ".")
    whole = re.sub(r"\bint\b", "num", whole)
    whole = re.sub(r"\bthrow\(", "throw_now(", whole)
    whole = re.sub(r"\b\d{19,}\b", large, whole)
    if re.search(r"\b(?:while|repeat|until|do|asm|builder)\b|[\"^]|\{-", whole):
        raise NotKnown(f"what is in {name}")
    return before + whole
