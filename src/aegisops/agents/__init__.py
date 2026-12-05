"""Typed contracts and TrueForge AgentSpec builders for AegisOps's 3 SRE roles."""

from .roles import (
    ForensicsInvestigatorInput,
    ForensicsInvestigatorOutput,
    OrchestratorInput,
    OrchestratorOutput,
    SandboxVerifierInput,
    SandboxVerifierOutput,
    build_forensics_delegation_prompt,
    build_orchestrator_manifest,
    build_sandbox_verifier_delegation_prompt,
)

__all__ = [
    "ForensicsInvestigatorInput",
    "ForensicsInvestigatorOutput",
    "OrchestratorInput",
    "OrchestratorOutput",
    "SandboxVerifierInput",
    "SandboxVerifierOutput",
    "build_forensics_delegation_prompt",
    "build_orchestrator_manifest",
    "build_sandbox_verifier_delegation_prompt",
]
