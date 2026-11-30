"""PyInstaller / direct-run entry point.

Adds src/ to the path so the packaged exe and `python run.py` both find the
package without an install. For normal use prefer `pip install .` then `zlts20`.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from zlts20.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
