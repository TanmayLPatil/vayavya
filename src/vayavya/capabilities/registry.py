"""The tool registry a phase actually receives.

Deliberately assembled from a fixed list rather than discovered by import: a phase
gets exactly the capabilities its purpose justifies, and adding a capability is a
reviewed change rather than a side effect of dropping a file in a directory.

Recon tools are added only when a `Recon` is supplied, because they need a scope
and a ledger to write into. A tool that cannot enforce scope must not exist in the
registry at all — that is a stronger guarantee than one that refuses at call time.
Findings tools are added only when a campaign is bound to a store.
"""

from __future__ import annotations

from ..campaign.workspace import Workspace
from ..core.system.store import FindingsStore
from ..core.tools.base import ToolRegistry
from ..core.tools.findings import ListFindingsTool, RecordFindingTool
from .recon import Recon, recon_tools
from .tools import ArtifactWriteTool, ScopeCheckTool, WorkspaceListTool, WorkspaceReadTool


def build_registry(
    workspace: Workspace,
    *,
    store: FindingsStore | None = None,
    campaign_id: str = "",
    recon: Recon | None = None,
) -> ToolRegistry:
    tools = [
        WorkspaceListTool(workspace),
        WorkspaceReadTool(workspace),
        ArtifactWriteTool(workspace),
        ScopeCheckTool(),
    ]
    if recon is not None:
        tools.extend(recon_tools(recon))
    if store is not None and campaign_id:
        tools.append(RecordFindingTool(store, campaign_id))
        tools.append(ListFindingsTool(store, campaign_id))
    return ToolRegistry(tools)


def builtin_names() -> list[str]:
    """Names of tools that need no campaign binding."""
    return ["workspace_list", "workspace_read", "artifact_write", "scope_check"]
