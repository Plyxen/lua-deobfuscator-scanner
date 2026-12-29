"""What is new in a script after an update: compare two files or two folders."""
import collections
import os

from . import files, report, scan

Summary = collections.namedtuple("Summary", "name verdict findings abilities urls names unread")
Change = collections.namedtuple("Change", "sort name before after news gone")

ADDED, CHANGED, REMOVED = "NEW FILE", "CHANGED", "GONE"


def summary(item):
    """What stands out in one file, in a form that can be compared."""
    name, data = item
    sort = files.kind(data)
    if sort in report.PROGRAMS or sort == "OFFICE FILE":
        verdict, _, lines, _ = report.describe(name, data)
        return Summary(name, verdict, {(scan.HIGH, line[2:]): set() for line in lines if line.startswith("- ")}, {}, (), (), ())
    found = scan.scan(data, name)
    return Summary(
        name, report.verdict(found), {key: set(words) for key, words in found.hits.items() if key[0] in (scan.HIGH, scan.NOTE)},
        {heading: set(words) for heading, words in report.abilities(found.text).items()}, tuple(found.urls),
        tuple(report.file_names(scan.URL.sub(" ", found.text))), tuple(dict.fromkeys(found.blind)))


def _read(path):
    """({name: data}, {name: why it could not be read})"""
    found, problems = {}, {}
    for entry in files.walk(path):
        if entry.problem:
            if not entry.same_as:
                problems[entry.name] = entry.problem
        elif files.kind(entry.data) != "binary" and (
                files.kind(entry.data) not in files.NOT_SCRIPTS or files.kind(entry.data) in (*report.PROGRAMS, "OFFICE FILE")):
            found[entry.name.replace("\\", "/")] = entry.data
        elif entry.name.lower().endswith((".lua", ".luac", ".ljbc", *scan.OTHER_SCRIPTS)):
            problems[entry.name] = "unknown binary data"
    return found, problems


def _news(old, new):
    """Lines about what ``new`` has and ``old`` has not."""
    lines, told = [], set()
    for key in sorted(new.findings, key=lambda key: (key[0] != scan.HIGH, key[1])):
        words = new.findings[key] - old.findings.get(key, set())
        if key not in old.findings or words:
            label = "" if key[0] == scan.HIGH else "good to know: "
            lines.append(label + key[1] + (": " + _some(words) if words else ""))
            told |= words
    for heading, words in new.abilities.items():
        more = words - old.abilities.get(heading, set()) - told
        if more:
            lines.append(f"{heading}: {_some(more)}")
    for heading, now, before in (("web addresses", new.urls, old.urls), ("file names", new.names, old.names), ("not checked", new.unread, old.unread)):
        more = [item for item in now if item not in before]
        if more:
            lines.append(f"{heading}: {_some(more)}")
    return lines


def _some(words, most=8):
    words = sorted(words)
    return ", ".join(word if len(word) <= 120 else word[:120] + "..." for word in words[:most]) + (
        f" and {len(words) - most} more" if len(words) > most else "")


def compare(before, after, jobs=None):
    """(list of Change, number of files that are the same, {name: why it could not be read})"""
    (old, bad_old), (new, bad_new) = _read(before), _read(after)
    if os.path.isfile(before) and os.path.isfile(after) and len(old) == len(new) == 1:
        old = dict(zip(new, old.values()))  # one script against another, whatever they are called
    same = {name for name in new if old.get(name) == new[name]}
    contents = collections.defaultdict(list)
    for name, data in old.items():
        contents[data].append(name)
    moved = {name for name in new if name not in old and new[name] in contents}
    changed = [name for name in new if name in old and name not in same]
    added = [name for name in new if name not in old and name not in moved]
    kept = {data for name, data in new.items() if name in moved}
    gone = [name for name in old if name not in new and old[name] not in kept]
    todo = [(name, old[name]) for name in changed] + [(name, new[name]) for name in changed + added]
    found = report.in_parallel(summary, todo, jobs)
    empty = Summary("", None, {}, {}, (), (), ())
    changes = [Change(CHANGED, name, a.verdict, b.verdict, _news(a, b), _news(b, a))
               for name, a, b in zip(changed, found, found[len(changed):])]
    changes += [Change(ADDED, name, None, b.verdict, _news(empty, b), []) for name, b in zip(added, found[2 * len(changed):])]
    changes.sort(key=lambda c: (report.VERDICTS.index(c.after), not c.news, c.name.lower()))
    changes += [Change(REMOVED, name, None, None, [], []) for name in sorted(gone, key=str.lower)]
    return changes, len(same) + len(moved), {**{f"{name} (old)": why for name, why in bad_old.items()}, **bad_new}
