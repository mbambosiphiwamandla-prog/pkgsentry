"""Typosquat detection: how close is a name to a popular package, without being it?"""

# characters attackers swap to make a name look like another
_CONFUSABLE = {"0": "o", "1": "l", "l": "i", "5": "s", "3": "e"}


def damerau_levenshtein(a, b):
    """Edit distance counting insert, delete, substitute and adjacent swap as 1."""
    da = {}
    maxd = len(a) + len(b)
    d = [[0] * (len(b) + 2) for _ in range(len(a) + 2)]
    d[0][0] = maxd
    for i in range(len(a) + 1):
        d[i + 1][0] = maxd
        d[i + 1][1] = i
    for j in range(len(b) + 1):
        d[0][j + 1] = maxd
        d[1][j + 1] = j
    for i in range(1, len(a) + 1):
        db = 0
        for j in range(1, len(b) + 1):
            i1 = da.get(b[j - 1], 0)
            j1 = db
            cost = 0 if a[i - 1] == b[j - 1] else 1
            if cost == 0:
                db = j
            d[i + 1][j + 1] = min(d[i][j] + cost,
                                  d[i + 1][j] + 1,
                                  d[i][j + 1] + 1,
                                  d[i1][j1] + (i - i1 - 1) + 1 + (j - j1 - 1))
        da[a[i - 1]] = i
    return d[len(a) + 1][len(b) + 1]


def _squash(name):
    for ch in "-_.":
        name = name.replace(ch, "")
    return name


def _deconfuse(name):
    return "".join(_CONFUSABLE.get(c, c) for c in name)


def check(name, popular_names):
    """Return (target, technique) if name looks like a squat of a popular package."""
    base = name.split("/")[-1].lower() if not name.startswith("@") else name
    if name.startswith("@"):
        return None  # scoped npm names are tied to an owner, skip
    if base in popular_names:
        return None
    for target in sorted(popular_names):
        if _squash(base) == _squash(target):
            return target, "separator trick (%s vs %s)" % (base, target)
        if len(base) >= 4 and _deconfuse(base) == _deconfuse(target) and base != target:
            return target, "look-alike characters (%s vs %s)" % (base, target)
        if len(target) >= 5 and damerau_levenshtein(base, target) == 1:
            return target, "one edit away from %s" % target
        for affix in ("-", "_"):
            if base in (target + affix + "js", "js" + affix + target, target + "s",
                        target + affix + "py", "python" + affix + target):
                if base != target:
                    return target, "common squat pattern of %s" % target
    return None
