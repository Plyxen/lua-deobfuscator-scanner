"""Look at a folder now and then, and check every new or changed file in it. Nothing is changed or deleted."""
import os
import time

EVERY = 3.0             # seconds between two looks
UNFINISHED = (".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload")


def seen(folder):
    """{path: (size, time)} of all files that a browser is not still writing."""
    found = {}
    for place, folders, names in os.walk(folder):
        folders[:] = [name for name in folders if not os.path.islink(os.path.join(place, name))]
        for name in names:
            path = os.path.join(place, name)
            try:
                state = os.lstat(path)
            except OSError:
                continue  # it is gone again
            if not name.lower().endswith(UNFINISHED) and not os.path.islink(path):
                found[path] = (state.st_size, state.st_mtime_ns)
    return found


class Watcher:
    """``look()`` gives the files that are new or changed since the last look."""

    def __init__(self, folder):
        self.folder = folder
        self.known, self.waiting = seen(folder), {}

    def look(self):
        now, found = seen(self.folder), []
        for path, state in now.items():
            if self.known.get(path) == state:
                self.waiting.pop(path, None)
            elif self.waiting.get(path) != state:
                self.waiting[path] = state  # it may still be growing, so wait for the next look
            else:
                del self.waiting[path]
                self.known[path] = state
                found.append(path)
        for kept in (self.known, self.waiting):
            for gone in [path for path in kept if path not in now]:
                del kept[gone]
        return found


def watch(folder, check, every=EVERY, looks=None):
    """Call ``check(path)`` for every new file until Ctrl+C is pressed, or for a number of looks."""
    watcher = Watcher(folder)
    while looks is None or looks > 0:
        time.sleep(every)
        for path in watcher.look():
            check(path)
        looks = None if looks is None else looks - 1
