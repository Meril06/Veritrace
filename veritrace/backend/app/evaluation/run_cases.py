"""Run the benchmark in an isolated data directory and print JSON. Used by the evaluation endpoint."""
import json
import os
import sys
import tempfile

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        os.environ["VERITRACE_DATA"] = d
        os.environ["VERITRACE_AUTH"] = "off"  # isolated temporary store, no accounts
        from fastapi.testclient import TestClient

        from app.evaluation.runner import run_all
        from app.main import app

        with TestClient(app) as c:
            json.dump(run_all(c), sys.stdout)
