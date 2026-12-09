# Gatelo Bandit launch entry. Embedded in the gatelo binary and written
# read-only into a private per-run directory; the interpreter is started as
# `python -I -S -B <this file> <bandit arguments>`.
#
# -I and -S keep every directory except the interpreter's own standard library
# off sys.path, so this script adds the engine install's site/ directory (the
# unpacked wheels). The runner passes that install in GATELO_ENGINE_DIR.
import importlib
import os
import sys

install = os.environ.get("GATELO_ENGINE_DIR", "")
if not os.path.isabs(install):
    sys.stderr.write("gatelo: GATELO_ENGINE_DIR is not an absolute path\n")
    sys.exit(3)
site = os.path.join(install, "site")
if not os.path.isdir(site):
    sys.stderr.write("gatelo: the engine's site directory is missing\n")
    sys.exit(3)
# Appended, so the wheels never shadow the standard library.
sys.path.append(site)

sys.exit(importlib.import_module("bandit.cli.main").main())
