import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).parents[1] / "scripts" / "evaluate_ollama.py"
SPEC = importlib.util.spec_from_file_location("evaluate_ollama_cli", SCRIPT_PATH)
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)


class LiveEvaluationCliTests(unittest.TestCase):
    def test_live_cli_selects_cases_and_writes_review_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "live-report.json"
            report = {
                "failed_cases": 0,
                "evaluation_mode": "real_model_inference_human_review",
            }
            with (
                patch.object(cli, "IncidentInvestigator") as investigator_factory,
                patch.object(cli, "run_live_model_evaluation", return_value=report) as live_runner,
                patch.object(
                    sys,
                    "argv",
                    [
                        "evaluate_ollama.py",
                        "--url",
                        "http://localhost:11434",
                        "--model",
                        "qwen2.5:3b",
                        "--max-cases",
                        "2",
                        "--case-ids",
                        "case-a,case-b",
                        "--output",
                        str(output),
                    ],
                ),
            ):
                exit_code = cli.main()

            self.assertEqual(exit_code, 0)
            investigator_factory.assert_called_once_with(
                None, "http://localhost:11434", "qwen2.5:3b"
            )
            live_runner.assert_called_once()
            kwargs = live_runner.call_args.kwargs
            self.assertEqual(kwargs["case_ids"], ["case-a", "case-b"])
            self.assertEqual(kwargs["max_cases"], 2)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), report)


