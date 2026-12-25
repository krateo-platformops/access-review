"""The small part of ICU MessageFormat the Access reviews catalog texts use, so a test can fill a message the way the
portal does and compare it with the English literal the chart carries.

Supported: {name}, {name, select, a {..} b {..} other {..}}, {name, plural, one {..} other {..}} with # for the number.
Not supported (the catalog texts of this page do not use them): quoting of braces, =N cases, number and date formats.
An argument the params do not hold raises KeyError, as the portal then shows the literal instead.
"""


def _branch_end(msg, i):
    """index of the } that closes the { at msg[i]"""
    depth = 0
    for j in range(i, len(msg)):
        if msg[j] == "{":
            depth += 1
        elif msg[j] == "}":
            depth -= 1
            if depth == 0:
                return j
    raise ValueError("unbalanced braces in " + repr(msg))


def _seq(msg, params, number=None):
    out, i = [], 0
    while i < len(msg):
        c = msg[i]
        if c == "{":
            end = _branch_end(msg, i)
            out.append(_arg(msg[i + 1:end], params, number))
            i = end + 1
        elif c == "#" and number is not None:
            out.append(str(number))
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _arg(body, params, number):
    parts = body.split(",", 2)
    name = parts[0].strip()
    if name not in params:
        raise KeyError(name)
    value = params[name]
    if len(parts) == 1:
        return str(value)
    kind, rest = parts[1].strip(), parts[2]
    branches, i = {}, 0
    while i < len(rest):
        if rest[i].isspace():
            i += 1
            continue
        j = i
        while not rest[j].isspace() and rest[j] != "{":
            j += 1
        label = rest[i:j]
        while rest[j].isspace():
            j += 1
        end = _branch_end(rest, j)
        branches[label] = rest[j + 1:end]
        i = end + 1
    if kind == "select":
        return _seq(branches.get(str(value), branches["other"]), params)
    if kind == "plural":
        chosen = branches["one"] if value == 1 and "one" in branches else branches["other"]
        return _seq(chosen, params, number=value)
    raise ValueError("unsupported argument type " + kind)


def fill(msg, params=None):
    return _seq(msg, params or {})
