"""File upload handling for IaC folder ingestion.

Supports ZIP file extraction so users can upload their IaC folders
as compressed archives through the DevUI chat interface.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Annotated

from agent_framework import tool
from pydantic import Field

# Persistent temp directory for extracted uploads (survives across tool calls in a session)
_UPLOAD_DIR = Path(tempfile.mkdtemp(prefix="iac-review-"))


@tool(approval_mode="never_require")
def extract_zip_upload(
    zip_file_path: Annotated[str, Field(description="Absolute path to the uploaded .zip file.")],
) -> str:
    """Extract an uploaded ZIP file containing IaC (Terraform/Bicep) files.

    Extracts the ZIP to a temporary directory and returns the extraction path,
    which can then be passed to scan_iac_folder and the parser tools.
    """
    zip_path = Path(zip_file_path)

    if not zip_path.exists():
        return json.dumps({"error": f"File not found: {zip_file_path}"})

    if not zip_path.suffix.lower() == ".zip":
        return json.dumps({"error": f"Expected a .zip file, got: {zip_path.suffix}"})

    try:
        extract_dir = _UPLOAD_DIR / zip_path.stem
        # Clean up if re-uploading same name
        if extract_dir.exists():
            shutil.rmtree(extract_dir)

        with zipfile.ZipFile(zip_path, "r") as zf:
            # Security: check for path traversal in zip entries
            for member in zf.namelist():
                member_path = Path(member)
                if member_path.is_absolute() or ".." in member_path.parts:
                    return json.dumps({
                        "error": f"Unsafe zip entry detected: {member}. Aborting extraction."
                    })

            zf.extractall(extract_dir)

        # Find the actual root — if zip contains a single top-level folder, use that
        extracted_items = list(extract_dir.iterdir())
        if len(extracted_items) == 1 and extracted_items[0].is_dir():
            actual_root = str(extracted_items[0])
        else:
            actual_root = str(extract_dir)

        # Inventory what was extracted
        tf_files = sorted(str(f.relative_to(actual_root)) for f in Path(actual_root).rglob("*.tf"))
        bicep_files = sorted(str(f.relative_to(actual_root)) for f in Path(actual_root).rglob("*.bicep"))

        return json.dumps({
            "extracted_to": actual_root,
            "terraform_files": tf_files,
            "bicep_files": bicep_files,
            "total_iac_files": len(tf_files) + len(bicep_files),
            "message": f"Extracted successfully. Use this path for scanning: {actual_root}",
        }, indent=2)

    except zipfile.BadZipFile:
        return json.dumps({"error": "The uploaded file is not a valid ZIP archive."})
    except Exception as e:
        return json.dumps({"error": f"Extraction failed: {e}"})
