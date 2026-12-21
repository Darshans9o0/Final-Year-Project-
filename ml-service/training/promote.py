"""Promote a trained candidate into model/ (or roll back to v1).

  venv\\Scripts\\python.exe training\\promote.py model_candidates\\v2
  venv\\Scripts\\python.exe training\\promote.py --rollback-v1

Promotion copies <candidate>/model.joblib -> model/<version>.joblib and replaces
model/metadata.json + model/metrics.json. The v1 file model/random_forest.joblib
is left in place; v1 metadata/metrics are kept in backups/v1-20260831/.
"""
import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = ROOT / "model"
V1_BACKUP = ROOT / "backups" / "v1-20260831"


def promote(candidate: Path):
    meta = json.loads((candidate / "metadata.json").read_text())
    target_name = f"{meta['model_version']}.joblib"
    shutil.copy2(candidate / meta.get("model_file", "model.joblib"), MODEL_DIR / target_name)
    meta["model_file"] = target_name
    (MODEL_DIR / "metadata.json").write_text(json.dumps(meta, indent=2))
    shutil.copy2(candidate / "metrics.json", MODEL_DIR / "metrics.json")
    print(f"Promoted {meta['model_version']} -> model/{target_name}")


def rollback_v1():
    for name in ["metadata.json", "metrics.json"]:
        shutil.copy2(V1_BACKUP / name, MODEL_DIR / name)
    for name in ["feature_extractor.py", "predictor.py", "schemas.py"]:
        shutil.copy2(V1_BACKUP / name, ROOT / "app" / name)
    print("Restored v1 metadata/metrics and v1 app code (model/random_forest.joblib was never removed).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", nargs="?")
    parser.add_argument("--rollback-v1", action="store_true")
    args = parser.parse_args()
    if args.rollback_v1:
        rollback_v1()
    elif args.candidate:
        promote(Path(args.candidate))
    else:
        parser.error("give a candidate directory or --rollback-v1")
        sys.exit(2)
