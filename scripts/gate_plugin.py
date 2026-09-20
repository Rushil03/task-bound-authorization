"""Pytest evidence plugin; a mandatory xfail, skip or collection drift is not a pass."""

import json
import os
from pathlib import Path

import pytest


class EvidencePlugin:
    def __init__(self):
        self.collected = []
        self.reports = []
        self.collection_errors = []

    def pytest_collection_modifyitems(self, items):
        case = os.environ.get("LPA_GATE_CASE")
        for item in items:
            groups = [mark.args[0] for mark in item.iter_markers("gate_case") if mark.args]
            if case and case not in groups:
                raise pytest.UsageError(f"mandatory test {item.nodeid} lacks marker {case}")
            self.collected.append(item.nodeid)

    def pytest_collectreport(self, report):
        if report.failed or report.skipped:
            self.collection_errors.append(str(report.longrepr))

    def pytest_runtest_logreport(self, report):
        self.reports.append(
            {
                "nodeid": report.nodeid,
                "when": report.when,
                "outcome": report.outcome,
                "xfail": hasattr(report, "wasxfail"),
            }
        )

    def pytest_sessionfinish(self, session, exitstatus):
        output = os.environ.get("LPA_GATE_REPORT")
        if output:
            Path(output).write_text(
                json.dumps(
                    {
                        "collected": self.collected,
                        "reports": self.reports,
                        "collection_errors": self.collection_errors,
                        "exit_code": int(exitstatus),
                    },
                    indent=2,
                )
                + "\n"
            )


def pytest_configure(config):
    config.pluginmanager.register(EvidencePlugin(), "lpa-evidence")
