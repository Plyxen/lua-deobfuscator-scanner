"""Drop Lua scripts, archives, programs or whole folders on this file to check them.

Nothing that you drop is run or changed. This is a .py and not a .bat on purpose: Windows would run parts
of a file name like "a&b.lua" as a command when it is dropped on a .bat file.
"""
import os
import sys

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    if sys.version_info < (3, 9):
        input("Python 3.9 or newer is needed. Get it from python.org, then try again. Press Enter to close: ")
        sys.exit(2)
    from lua_deobfuscator_scanner.cli import dropped
    sys.exit(dropped(sys.argv[1:], os.path.join(here, "out")))
