"""Comparison engine tool for matching IaC config against security baselines."""

from __future__ import annotations

import json
from typing import Annotated

from agent_framework import tool
from pydantic import Field


@tool(approval_mode="never_require")
def compare_resource_with_baseline(
    resource_json: Annotated[str, Field(description="JSON string of a parsed IaC resource object with 'properties' dict.")],
    baseline_json: Annotated[str, Field(description="JSON string of the security baseline for this resource type, with 'controls' array.")],
) -> str:
    """Compare a single IaC resource's configuration against its Azure Security Baseline.

    Returns a structured comparison report with PASS/FAIL/UNKNOWN/N_A status per control.
    """
    try:
        resource = json.loads(resource_json)
        baseline = json.loads(baseline_json)
    except json.JSONDecodeError as e:
        return json.dumps({"error": f"Invalid JSON input: {e}"})

    properties = resource.get("properties", {})
    controls = baseline.get("controls", [])
    results = []

    for control in controls:
        control_id = control.get("id", "?")
        title = control.get("title", "")
        category = control.get("category", "")
        severity = control.get("severity", "Medium")
        recommendation = control.get("recommendation", "")
        check_properties = control.get("check_properties", [])

        if not check_properties:
            results.append({
                "control_id": control_id,
                "title": title,
                "category": category,
                "severity": severity,
                "status": "N_A",
                "detail": "No automated check available for this control.",
                "recommendation": recommendation,
            })
            continue

        control_status = "PASS"
        details = []

        for check in check_properties:
            prop_name = check.get("property", "")
            expected = check.get("expected")
            check_type = check.get("check_type", "equals")

            actual = properties.get(prop_name)

            if actual is None:
                # Property not set in IaC
                status = "FAIL"
                detail = f"Property '{prop_name}' is not set (expected: {expected})"
            elif isinstance(actual, str) and actual.startswith("<expression:"):
                status = "UNKNOWN"
                detail = f"Property '{prop_name}' uses a dynamic expression and cannot be statically verified"
            elif check_type == "equals":
                if str(actual).lower() == str(expected).lower():
                    status = "PASS"
                    detail = f"'{prop_name}' = {actual} (matches expected: {expected})"
                else:
                    status = "FAIL"
                    detail = f"'{prop_name}' = {actual} (expected: {expected})"
            elif check_type == "not_equals":
                if str(actual).lower() != str(expected).lower():
                    status = "PASS"
                    detail = f"'{prop_name}' = {actual} (correctly not '{expected}')"
                else:
                    status = "FAIL"
                    detail = f"'{prop_name}' = {actual} (should not be '{expected}')"
            elif check_type == "exists":
                status = "PASS"
                detail = f"'{prop_name}' is configured"
            elif check_type == "minimum":
                try:
                    if float(actual) >= float(expected):
                        status = "PASS"
                        detail = f"'{prop_name}' = {actual} (meets minimum: {expected})"
                    else:
                        status = "FAIL"
                        detail = f"'{prop_name}' = {actual} (below minimum: {expected})"
                except (ValueError, TypeError):
                    status = "UNKNOWN"
                    detail = f"Cannot evaluate numeric check for '{prop_name}' = {actual}"
            else:
                status = "UNKNOWN"
                detail = f"Unknown check type '{check_type}' for '{prop_name}'"

            details.append({"property": prop_name, "status": status, "detail": detail})

            if status == "FAIL":
                control_status = "FAIL"
            elif status == "UNKNOWN" and control_status == "PASS":
                control_status = "UNKNOWN"

        results.append({
            "control_id": control_id,
            "title": title,
            "category": category,
            "severity": severity,
            "status": control_status,
            "checks": details,
            "recommendation": recommendation,
        })

    summary = {
        "resource_type": resource.get("azure_resource_type", "unknown"),
        "resource_name": resource.get("resource_name", "unnamed"),
        "total_controls": len(results),
        "pass": sum(1 for r in results if r["status"] == "PASS"),
        "fail": sum(1 for r in results if r["status"] == "FAIL"),
        "unknown": sum(1 for r in results if r["status"] == "UNKNOWN"),
        "not_applicable": sum(1 for r in results if r["status"] == "N_A"),
    }

    return json.dumps({"summary": summary, "results": results}, indent=2)
