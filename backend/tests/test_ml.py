"""Training script → bundle → loader round trip, on a tiny synthetic set (checks plumbing, not accuracy)."""
import csv
import subprocess
import sys
from pathlib import Path

from app.services.ml import load_model
from app.services.url_features import FEATURE_NAMES, url_feature_vector

BACKEND = Path(__file__).resolve().parent.parent


def _write(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "label"])
        w.writerows(rows)


def test_train_and_load_bundle(tmp_path):
    good = [(f"https://www.site{i}.com/page{j}", 0) for i in range(12) for j in range(3)]
    bad = [(f"http://bank{i}-kyc-verify.xyz/login{j}.php", "phishing") for i in range(12) for j in range(3)]
    for name in ("train", "val"):
        _write(tmp_path / f"{name}.csv", good + bad)
    out = tmp_path / "m.joblib"
    subprocess.run([sys.executable, "-m", "ml.train_url_model", "--train", str(tmp_path / "train.csv"), "--val", str(tmp_path / "val.csv"),
                    "--out", str(out), "--report", str(tmp_path / "r.json"), "--dataset-name", "synthetic-test"],
                   cwd=BACKEND, check=True, capture_output=True)
    m = load_model(str(out))
    assert m is not None and m.feature_names == FEATURE_NAMES
    row = [[url_feature_vector("http://bank99-kyc-verify.xyz/login.php")[f] for f in m.feature_names]]
    assert m.estimator.predict_proba(row)[0][1] > 0.5
