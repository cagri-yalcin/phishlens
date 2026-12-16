import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))                    # helpers
sys.path.insert(0, str(HERE.parent / "src"))     # run without installing
