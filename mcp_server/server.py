"""Azure Security Baselines MCP Server.

A custom MCP server that serves Azure Security Baselines as searchable
reference data via stdio transport. Used by the Security Reviewer Agent.

Usage (standalone test):
    python -m mcp_server.server
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp.server.fastmcp import FastMCP

BASELINES_DIR = Path(__file__).resolve().parent / "baselines"

mcp = FastMCP(
    "Azure Security Baselines",
    instructions="Provides Azure Security Baseline data for comparing IaC configurations against Microsoft's recommended security controls.",
)

# Cache loaded baselines
_baselines_cache: dict[str, dict] = {}
_index: dict | None = None


def _load_index() -> dict:
    """Load the baselines index file."""
    global _index
    if _index is None:
        index_path = BASELINES_DIR / "index.json"
        if index_path.exists():
            with open(index_path, "r", encoding="utf-8") as f:
                _index = json.load(f)
        else:
            _index = {"resource_types": [], "baseline_files": {}}
    return _index


def _load_baseline(resource_type: str) -> dict | None:
    """Load a baseline file for a given resource type."""
    if resource_type in _baselines_cache:
        return _baselines_cache[resource_type]

    index = _load_index()
    filename = index.get("baseline_files", {}).get(resource_type)
    if not filename:
        return None

    filepath = BASELINES_DIR / filename
    if not filepath.exists():
        return None

    with open(filepath, "r", encoding="utf-8") as f:
        baseline = json.load(f)

    _baselines_cache[resource_type] = baseline
    return baseline


@mcp.tool()
def list_resource_types() -> str:
    """List all Azure resource types that have security baselines available."""
    index = _load_index()
    return json.dumps({
        "resource_types": index.get("resource_types", []),
        "count": len(index.get("resource_types", [])),
    }, indent=2)


@mcp.tool()
def search_baseline(resource_type: str) -> str:
    """Get the security baseline for a specific Azure resource type.

    Args:
        resource_type: The Azure resource type (e.g., 'Microsoft.Storage/storageAccounts').
    """
    baseline = _load_baseline(resource_type)
    if baseline is None:
        # Try partial match
        index = _load_index()
        matches = [
            rt for rt in index.get("resource_types", [])
            if resource_type.lower() in rt.lower()
        ]
        if matches:
            baseline = _load_baseline(matches[0])
            if baseline:
                return json.dumps(baseline, indent=2)
            return json.dumps({"error": f"Baseline file missing for {matches[0]}"})
        return json.dumps({
            "error": f"No security baseline found for resource type: {resource_type}",
            "available_types": index.get("resource_types", []),
        })

    return json.dumps(baseline, indent=2)


@mcp.tool()
def get_control_details(control_id: str) -> str:
    """Get detailed information about a specific security control across all resource types.

    Args:
        control_id: The control identifier (e.g., 'NS-2', 'DP-3', 'IM-1').
    """
    index = _load_index()
    results = []

    for resource_type in index.get("resource_types", []):
        baseline = _load_baseline(resource_type)
        if not baseline:
            continue
        for control in baseline.get("controls", []):
            if control.get("id", "").upper() == control_id.upper():
                results.append({
                    "resource_type": resource_type,
                    **control,
                })

    if not results:
        return json.dumps({
            "error": f"No control found with ID: {control_id}",
            "hint": "Control IDs use format like NS-1, DP-3, IM-1, LT-4, PA-7, ES-1",
        })

    return json.dumps({
        "control_id": control_id,
        "occurrences": len(results),
        "details": results,
    }, indent=2)


@mcp.tool()
def search_controls_by_category(category: str) -> str:
    """Search for security controls by category name.

    Args:
        category: Category to search for (e.g., 'Network Security', 'Data Protection', 'Identity Management').
    """
    index = _load_index()
    results = []

    for resource_type in index.get("resource_types", []):
        baseline = _load_baseline(resource_type)
        if not baseline:
            continue
        for control in baseline.get("controls", []):
            if category.lower() in control.get("category", "").lower():
                results.append({
                    "resource_type": resource_type,
                    **control,
                })

    if not results:
        return json.dumps({
            "error": f"No controls found for category: {category}",
            "available_categories": sorted(set(
                c.get("category", "")
                for rt in index.get("resource_types", [])
                for c in (_load_baseline(rt) or {}).get("controls", [])
            )),
        })

    return json.dumps({
        "category": category,
        "total_controls": len(results),
        "controls": results,
    }, indent=2)


if __name__ == "__main__":
    # Run as stdio MCP server
    mcp.run(transport="stdio")
