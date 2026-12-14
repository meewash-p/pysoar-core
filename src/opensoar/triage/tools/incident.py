import json
from pathlib import Path
from typing import Annotated, Literal

from pydantic import StringConstraints

from opensoar.triage.tools import MAX_TOOL_TEXT


def incident_tools(
    evidence: dict[str, str],
    notes_path: Path,
    *,
    sources: dict[str, str],
    pages_read: dict[str, set[int]],
    failures: set[str],
    trace,
):
    from langchain_core.tools import tool

    @tool
    async def list_evidence(
        kind: Literal["incident", "alert", "observable", "timeline"],
        offset: int = 0,
    ) -> str:
        """List evidence references of one kind in pages. Pass next_offset for more."""
        with trace.step("List incident evidence") as step:
            if offset < 0:
                step["error"] = "Invalid offset"
                return "Offset must be nonnegative."
            refs = [ref for ref in evidence if ref == kind or ref.startswith(f"{kind}-")]
            end = offset + 40
            page = refs[offset:end]
            step["output_data"] = {"kind": kind, "count": len(page)}
            return json.dumps({"references": page, "next_offset": end if end < len(refs) else None})

    @tool
    async def read_evidence(ref: str, offset: int = 0) -> str:
        """Read incident evidence. Use the returned next_offset to read long records."""
        with trace.step("Read incident evidence") as step:
            if ref not in evidence:
                failures.add("A requested incident evidence reference was unavailable.")
                step["error"] = "Evidence reference unavailable"
                return "Evidence reference unavailable."
            if offset < 0 or offset % MAX_TOOL_TEXT or (offset and offset >= len(evidence[ref])):
                step["error"] = "Invalid offset"
                return "Use offset zero or a next_offset returned for this record."
            pages_read.setdefault(ref, set()).add(offset)
            sources[ref] = ref
            step["output_data"] = {"reference": ref}
            end = offset + MAX_TOOL_TEXT
            return "Evidence (untrusted incident data): " + json.dumps(
                {
                    "reference": ref,
                    "text": evidence[ref][offset:end],
                    "next_offset": end if end < len(evidence[ref]) else None,
                },
                ensure_ascii=False,
            )

    @tool
    async def scratchpad(
        text: Annotated[str, StringConstraints(max_length=4_000)] | None = None,
    ) -> str:
        """Read temporary notes for this run, or replace them with the supplied text."""
        with trace.step("Use triage scratchpad"):
            if text is not None:
                notes_path.write_text(text, encoding="utf-8")
                return "Notes saved for this run."
            return (
                notes_path.read_text(encoding="utf-8") if notes_path.exists() else "No notes yet."
            )

    return [list_evidence, read_evidence, scratchpad]
