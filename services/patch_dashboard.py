"""Streamlit presentation for the scan-bound patch workflow."""

import streamlit as st

from services.patch_session import (
    authorized_download, decide_patch, finding_choices, generate_for_selection, patch_session,
    review_for, validate_patch,
)


def _download(state, archive, data, patch_id, key):
    download = authorized_download(state, archive, data, patch_id)
    if download:
        name, content = download
        st.download_button("Download approved patch", content, file_name=name, mime="text/x-diff", key=key)
    else:
        st.caption("Download unavailable until this exact patch is approved and verified.")


def render_patches(data, archive, state, *, reports=False):
    st.subheader("Approved Remediation Patches" if reports else "Remediation Patches")
    st.caption("Validation checks manifest integrity and syntax only. Approval covers the exact manifest patch. "
               "Reviewer identity is self-reported and reviews are session-local. Dependency resolution, runtime "
               "compatibility and complete vulnerability remediation remain unverified.")
    if not data or archive is None:
        st.info("Complete a scan to generate and review remediation patches.")
        return
    try:
        workflow = patch_session(state, archive, data)
    except (ValueError, AttributeError, TypeError):
        st.warning("The active scan snapshot is unavailable or stale. Run a new scan.")
        return
    patches = workflow["patches"]
    if reports:
        approved = [(pid, p, review_for(workflow, pid)) for pid, p in patches.items()
                    if review_for(workflow, pid)["decision"] == "APPROVED"]
        if not approved:
            st.info("No approved patches for this scan.")
        for pid, patch, review in approved:
            payload = patch["payload"]
            st.write({"Package": payload["package"], "Original version": payload["installed_version"],
                      "Proposed version": payload["proposed_version"], "Manifest": payload["manifest_path"],
                      "Advisories": payload["vulnerability_ids"], "Validation": "VALIDATED",
                      "Decision": review["decision"], "Reviewer": review["reviewer_identity"],
                      "UTC timestamp": review["decision_timestamp"], "Patch ID": pid})
            _download(state, archive, data, pid, "report-download-" + pid)
        return

    reviews = [review_for(workflow, pid) for pid in patches]
    for col, label, count in zip(st.columns(4), ("Generated", "Validated", "Approved", "Rejected"),
                                (len(patches), sum(v.get("validation_status") == "VALIDATED" for v in
                                 workflow["validations"].values()), sum(r["decision"] == "APPROVED" for r in reviews),
                                 sum(r["decision"] == "REJECTED" for r in reviews))):
        col.metric(label, count)
    if not patches:
        st.info("No patches generated for this scan.")
    choices = finding_choices(data)
    if not choices:
        st.info("No version-specific findings are available for patch generation.")
        return
    identity = workflow["scan_identity"]
    selected = st.selectbox("Version-specific finding", list(choices), index=None,
        format_func=lambda k: " · ".join(str(choices[k]["finding"].get(f, "")) for f in
                                        ("ecosystem", "package", "installed_version", "vulnerability_id")),
        key="patch-finding-" + identity, placeholder="Select a finding")
    if selected is None:
        return
    choice = choices[selected]
    finding, declaration = choice["finding"], choice["declaration"] or {}
    st.write({"Package": finding.get("package"), "Ecosystem": finding.get("ecosystem"),
              "Installed/resolved": finding.get("installed_version"), "Advisory": finding.get("vulnerability_id"),
              "Severity": finding.get("severity", "UNKNOWN"), "Manifest": declaration.get("manifest_path"),
              "Declaration": declaration.get("declaration") if choice["eligible"] else "Not shown for unsupported declarations",
              "Fingerprint": declaration.get("declaration_fingerprint")})
    st.caption("A fix for this advisory may leave other vulnerabilities unresolved.")
    if not choice["eligible"] or not choice["candidates"]:
        st.warning("No unique supported exact direct declaration and eligible OSV fix are available.")
        return
    version = st.selectbox("OSV fixed-version candidate", choice["candidates"], index=None,
                           key=f"patch-version-{identity}-{selected}", placeholder="Select a version")
    if st.button("Generate Remediation Patch", disabled=version is None, key="generate-patch-" + identity):
        try:
            with st.spinner("Generating patch from retained snapshot…"):
                result = generate_for_selection(state, archive, data, selected, version)
            if result.get("generation_status") != "GENERATED":
                st.warning(result.get("reason", "Patch could not be generated."))
            else:
                # Metrics and empty states were rendered before the button event.
                # Rerun once so the whole page reflects the committed state.
                st.rerun()
        except (ValueError, KeyError, OSError):
            st.error("Patch generation could not verify the active scan.")
    pid = workflow["selections"].get((selected, version))
    if not pid:
        return
    patch = workflow["patches"][pid]
    p = patch["payload"]
    st.write({"Package": p["package"], "Ecosystem": p["ecosystem"], "Advisories": p["vulnerability_ids"],
              "Original": p["installed_version"], "Proposed": p["proposed_version"], "Declaration": p["original_declaration"],
              "Manifest": p["manifest_path"], "Patch ID": pid, "SHA-256": patch["patch_sha256"],
              "Generation": patch["generation_status"]})
    st.caption("Generated preview only. No project files have been changed.")
    st.code(p["unified_diff"], language="diff")
    for limitation in patch.get("limitations", []):
        st.caption(limitation)
    if st.button("Validate Patch", key="validate-" + pid):
        validate_patch(state, archive, data, pid)
        st.rerun()
    validation = workflow["validations"].get(pid, {})
    st.write("Manifest validation: " + validation.get("validation_status", "NOT_RUN"))
    if validation:
        st.caption(validation.get("reason", ""))
        for item in validation.get("evidence", []) + validation.get("limitations", []):
            st.caption(item)
    review = review_for(workflow, pid)
    st.write("Patch review: " + review["decision"])
    if review["decision"] == "PENDING":
        reviewer = st.text_input("Reviewer identity (self-reported)", key="reviewer-" + pid, max_chars=200)
        comment = st.text_area("Review comment (required for rejection)", key="comment-" + pid, max_chars=2000)
        left, right = st.columns(2)
        approve = left.button("Approve patch", key="approve-patch-" + pid,
                              disabled=not reviewer.strip() or validation.get("validation_status") != "VALIDATED")
        reject = right.button("Reject patch", key="reject-patch-" + pid,
                              disabled=not reviewer.strip() or not comment.strip())
        if approve or reject:
            try:
                review = decide_patch(state, archive, data, pid, "APPROVED" if approve else "REJECTED", reviewer, comment)
            except ValueError:
                st.error("Decision could not be recorded. Verify the reviewer and validation evidence.")
            else:
                st.rerun()
    if review["decision"] != "PENDING":
        st.write({"Decision": review["decision"], "Reviewer": review["reviewer_identity"],
                  "UTC timestamp": review["decision_timestamp"], "Comment": review["comment"]})
        if review["decision"] == "APPROVED":
            _download(state, archive, data, pid, "patch-download-" + pid)
