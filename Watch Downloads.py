"""Double-click this to check everything that you download from now on, until you close the window.

Nothing is run, changed or deleted, and it does not start by itself.
"""
import os
import sys

if __name__ == "__main__":
    if sys.version_info < (3, 9):
        input("Python 3.9 or newer is needed. Get it from python.org, then try again. Press Enter to close: ")
        sys.exit(2)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from lua_deobfuscator_scanner.cli import main
    try:
        code = main(["watch", *sys.argv[1:2]])
    except Exception as error:  # the window would close before anyone could read it
        print(f"This went wrong, so nothing is checked any more: {type(error).__name__}: {error}")
        code = 2
    if code:
        input("Press Enter to close: ")
    sys.exit(code)
