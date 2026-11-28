"""Run from the repository root: python3 -m scripts.evaluate."""
import json
from pathlib import Path
from casetrace.models import evaluate

if __name__ == "__main__":
    target = Path(".local/evaluation.json")
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(evaluate(), indent=2))
    print(f"Saved synthetic evaluation to {target}")
