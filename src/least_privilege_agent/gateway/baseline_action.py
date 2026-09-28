"""Trusted baseline wiring over the common action/recovery pipeline."""

from least_privilege_agent.gateway.baseline_admit import admit_baseline_operation
from least_privilege_agent.gateway.baseline_prepare import prepare_baseline_proposal
from least_privilege_agent.gateway.release import authorize_baseline_release, emit_baseline_result
from least_privilege_agent.gateway.task_action import _ActionOrchestrator


class BaselineActionOrchestrator(_ActionOrchestrator):
    """Use the signed registered baseline mode; action input cannot select a mode."""

    _prepare = staticmethod(prepare_baseline_proposal)
    _admit = staticmethod(admit_baseline_operation)
    _authorize_release = staticmethod(authorize_baseline_release)
    _emit_result = staticmethod(emit_baseline_result)

    def authenticate(self, token: str) -> None:
        self.credentials.authenticate_baseline(token)
