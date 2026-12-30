"""Tolerant but bounded parsers for untrusted JSON, JSONC and YAML."""

import json
from typing import Any

import yaml


class ParseError(ValueError):
    pass


def strip_jsonc(text: str) -> str:
    """Remove comments and trailing commas, leaving string contents untouched."""
    out: list[str] = []
    index, length, in_string = 0, len(text), False
    while index < length:
        char = text[index]
        if in_string:
            out.append(char)
            if char == "\\" and index + 1 < length:
                out.append(text[index + 1])
                index += 1
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
            out.append(char)
        elif text.startswith("//", index):
            end = text.find("\n", index)
            index = length if end == -1 else end
            continue
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = length if end == -1 else end + 2
            continue
        elif char in "}]":
            position = len(out) - 1
            while position >= 0 and out[position].isspace():
                position -= 1
            if position >= 0 and out[position] == ",":
                del out[position]
            out.append(char)
        else:
            out.append(char)
        index += 1
    return "".join(out)


def load_json(text: str, *, jsonc: bool = False) -> Any:
    try:
        return json.loads(strip_jsonc(text) if jsonc else text)
    except (ValueError, RecursionError) as error:
        raise ParseError(f"JSON invalide ({type(error).__name__})") from error


class _NoAliasLoader(yaml.SafeLoader):
    """Aliases are refused: they allow small files to expand into huge structures."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise ParseError("alias YAML refusé")
        return super().compose_node(parent, index)


def load_yaml(text: str) -> Any:
    try:
        return yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 - subclass of SafeLoader
    except ParseError:
        raise
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        raise ParseError(f"YAML invalide ({type(error).__name__})") from error


def as_dict(value: Any) -> dict[str, Any]:
    return {str(k): v for k, v in value.items()} if isinstance(value, dict) else {}


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def as_str(value: Any) -> str:
    return value if isinstance(value, str) else ""
