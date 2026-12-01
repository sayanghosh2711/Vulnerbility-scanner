"""Named predicates usable as `when=` conditions on .cxql sinks.

Each takes the call context built by the taint engine:
  call   the IR call expression        args / kw   argument expressions
  argv   evaluated argument Values     kwv         evaluated keyword Values
  recv   Value of the receiver (or None)
"""
from __future__ import annotations

import re

from .ir import dotted, str_value


def _lit(e):
    return e.get("v") if isinstance(e, dict) and e.get("k") == "lit" else None


def _is_true(e):
    return isinstance(e, dict) and e.get("k") == "lit" and e.get("v") is True


def _is_false(e):
    return isinstance(e, dict) and e.get("k") == "lit" and e.get("v") is False


def _obj_get(e, key):
    """Value expr for `key` in a dict/object literal, else None."""
    if not isinstance(e, dict) or e.get("k") != "coll" or e.get("t") not in ("dict", "object"):
        return None
    for k, v in zip(e.get("keys", []), e["items"]):
        if isinstance(k, dict) and str_value(k) == key:
            return v
    return None


def _list_strs(e):
    if isinstance(e, dict) and e.get("k") == "coll" and e.get("t") in ("list", "tuple", "set"):
        return [str_value(x) for x in e["items"] if str_value(x) is not None]
    return []


def shell_true(ctx):
    return _is_true(ctx["kw"].get("shell"))


def yaml_unsafe(ctx):
    loader = ctx["kw"].get("Loader") or (ctx["args"][1] if len(ctx["args"]) > 1 else None)
    name = dotted(loader) if loader else None
    return not (name and name.split(".")[-1] in ("SafeLoader", "CSafeLoader"))


def lxml_unsafe_parser(ctx):
    parser = ctx["kw"].get("parser") or (ctx["args"][1] if len(ctx["args"]) > 1 else None)
    if parser is None:
        return False
    ctor = parser if parser.get("k") == "call" else None
    if ctor is None and len(ctx["argv"]) > 1:
        ctor = ctx["argv"][1].ctor
    if ctor is None and "parser" in ctx["kwv"]:
        ctor = ctx["kwv"]["parser"].ctor
    if not ctor or ctor.get("k") != "call":
        return False
    return not _is_false(ctor["kw"].get("resolve_entities"))


def sax_external_entities(ctx):
    recv = ctx["recv"]
    for method, call in (recv.facts if recv is not None else []):
        if method == "setFeature" and len(call["args"]) >= 2:
            feat = dotted(call["args"][0]) or str_value(call["args"][0]) or ""
            if feat.split(".")[-1] in ("feature_external_ges", "feature_external_pes") and _is_true(call["args"][1]):
                return True
    return False


def libxml_noent(ctx):
    opts = ctx["args"][1] if len(ctx["args"]) > 1 else None
    return _is_true(_obj_get(opts, "noent")) or _is_true(_obj_get(opts, "dtdload"))


def html_string(ctx):
    return bool(ctx["argv"]) and "html" in ctx["argv"][0].shape


def sql_like_string(ctx):
    return bool(ctx["argv"]) and "sql" in ctx["argv"][0].shape


def js_shell_option(ctx):
    return any(_is_true(_obj_get(a, "shell")) for a in ctx["args"][1:])


def string_arg(ctx):
    return bool(ctx["args"]) and ctx["args"][0].get("k") != "func"


def not_usedforsecurity_false(ctx):
    return not _is_false(ctx["kw"].get("usedforsecurity"))


def pyjwt_unverified(ctx):
    opts = ctx["kw"].get("options")
    if _is_false(_obj_get(opts, "verify_signature")) or _is_false(ctx["kw"].get("verify")):
        return True
    return "none" in [s.lower() for s in _list_strs(ctx["kw"].get("algorithms"))]


def weak_hash_name(ctx):
    name = str_value(ctx["args"][0]) if ctx["args"] else None
    return bool(name) and name.lower().replace("-", "") in ("md5", "md4", "sha1")


def jwt_alg_none(ctx):
    opts = ctx["args"][2] if len(ctx["args"]) > 2 else None
    return "none" in [s.lower() for s in _list_strs(_obj_get(opts, "algorithms"))]


def always(ctx):
    return True


def format_has_unbounded_string(ctx):
    """A literal format argument with %s or %[ and no field width (scanf/sprintf families)."""
    for a in ctx["args"]:
        fmt = str_value(a)
        if fmt and re.search(r"%(?!%)[-+ #0]*\*?(?:s|\[|ls|S)", fmt):
            return True
    return False


def curl_url_option(ctx):
    opt = ctx["args"][1] if len(ctx["args"]) > 1 else None
    name = (dotted(opt) or "") if opt else ""
    return name.split(".")[-1] in ("CURLOPT_URL", "CURLOPT_PROXY", "CURLOPT_REFERER")


XXE_SAFE = re.compile(r"disallow-doctype-decl|ACCESS_EXTERNAL_DTD|external-general-entities\W+false|"
                      r"setExpandEntityReferences\(\s*false|SUPPORT_DTD\W+false|IS_SUPPORTING_EXTERNAL_ENTITIES\W+false",
                      re.I)


def java_xxe_unsafe(ctx):
    """True unless this file hardens its XML parsers (disallow-doctype-decl, ACCESS_EXTERNAL_DTD, ...)."""
    text = "\n".join(ctx["an"].m.lines)
    return not XXE_SAFE.search(text)


def weak_cipher_name(ctx):
    name = str_value(ctx["args"][0]) if ctx["args"] else None
    if not name:
        return False
    n = name.upper()
    return bool(re.match(r"^(DES|DESEDE|3DES|RC2|RC4|ARCFOUR|BLOWFISH)\b", n)) or "/ECB/" in n or n == "AES"


SECURITY_WORDS = re.compile(r"token|passw|secret|nonce|salt|session|otp|key|csrf|reset|captcha|auth", re.I)


def security_context(ctx):
    """The call sits on a line or in a function whose names suggest a security value."""
    an, line = ctx["an"], ctx["call"]["line"]
    text = an.m.lines[line - 1] if 0 < line <= len(an.m.lines) else ""
    return bool(SECURITY_WORDS.search(text) or (an.fn and SECURITY_WORDS.search(an.fn["name"])))


def jackson_default_typing(ctx):
    text = "\n".join(ctx["an"].m.lines)
    return bool(re.search(r"enableDefaultTyping|activateDefaultTyping|@JsonTypeInfo\s*\(\s*use\s*=\s*JsonTypeInfo\.Id\.CLASS",
                          text))


PREDICATES = {
    "shell-true": shell_true, "yaml-unsafe": yaml_unsafe, "lxml-unsafe-parser": lxml_unsafe_parser,
    "sax-external-entities": sax_external_entities, "libxml-noent": libxml_noent, "html-string": html_string,
    "sql-like-string": sql_like_string, "js-shell-option": js_shell_option, "string-arg": string_arg,
    "not-usedforsecurity-false": not_usedforsecurity_false, "pyjwt-unverified": pyjwt_unverified,
    "weak-hash-name": weak_hash_name, "jwt-alg-none": jwt_alg_none, "always": always,
    "format-has-unbounded-string": format_has_unbounded_string, "curl-url-option": curl_url_option,
    "java-xxe-unsafe": java_xxe_unsafe, "weak-cipher-name": weak_cipher_name, "security-context": security_context,
    "jackson-default-typing": jackson_default_typing,
}


def check(name: str, ctx) -> bool:
    fn = PREDICATES.get(name)
    if fn is None:
        raise KeyError(f"unknown .cxql predicate when={name}")
    return fn(ctx)
