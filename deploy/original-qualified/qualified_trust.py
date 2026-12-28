"""Trust validation for enrolled protected original-shaped Xbox release workflow."""
from __future__ import annotations
import os, base64, re, hashlib
from release_guard import OPAQUE_HELPER_SHA256
WORKFLOW_PATH=".github/workflows/xbox-original-qualified-release.yml"
REPO="loudply0-eng/Xbox-Hub-Builder"
SHA40=re.compile(r"[0-9a-f]{40}")
SHA64=re.compile(r"[0-9a-f]{64}")
LEGACY_WORKFLOW_ID=428075352
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def validate_run(run,metadata,http_json,json_loads_strict):
    workflow_id=os.getenv("XBOXHUB_QUALIFIED_WORKFLOW_ID","")
    expected_blob=os.getenv("XBOXHUB_QUALIFIED_WORKFLOW_BLOB_SHA","")
    need(workflow_id.isdecimal() and int(workflow_id)>0 and int(workflow_id)!=LEGACY_WORKFLOW_ID and SHA40.fullmatch(expected_blob), "Qualified workflow enrollment absent or invalid")
    head=run.get("head_sha")
    need(type(metadata.get("builderRunId")) is int and metadata["builderRunId"]==run.get("id") and metadata.get("builderRunAttempt")==1 and run.get("run_attempt")==1
       and run.get("status")=="completed" and run.get("conclusion")=="success" and run.get("head_branch")=="main" and run.get("workflow_id")==int(workflow_id)
       and run.get("path")==WORKFLOW_PATH and run.get("event") in ("push","workflow_dispatch") and run.get("repository",{}).get("full_name")==REPO
       and run.get("actor",{}).get("id")==277810005 and run.get("triggering_actor",{}).get("id")==277810005
       and isinstance(head,str) and SHA40.fullmatch(head) and metadata.get("builderCommit")==head, "Exact protected owner-triggered original qualification run not proven")
    need(metadata.get("qualificationContract")=="xbox-original-qualified-v1" and metadata.get("originalHelperSha256")==OPAQUE_HELPER_SHA256, "Original helper qualification absent")
    for key in ("appSha256","encryptedSha256"):
        need(isinstance(metadata.get(key),str) and SHA64.fullmatch(metadata[key]),"Qualified app/encrypted identity invalid")
    base=f"https://api.github.com/repos/{REPO}/contents/"
    workflow=http_json(base+WORKFLOW_PATH+"?ref="+head)
    need(workflow.get("path")==WORKFLOW_PATH and workflow.get("sha")==expected_blob,"Enrolled protected workflow blob changed")
    intent=http_json(base+"release-intent/xbox-stable.json?ref="+head)
    need(intent.get("path")=="release-intent/xbox-stable.json" and intent.get("encoding")=="base64","Protected release intent absent")
    raw=base64.b64decode("".join(intent.get("content","").split()),validate=True)
    need(len(raw)<=8192,"Release intent over limit")
    pin=json_loads_strict(raw)
    need(pin.get("schemaVersion")==1 and pin.get("enabled") is True and pin.get("sourceSha")==metadata.get("sourceSha") and pin.get("version")==metadata.get("version"),"Qualified candidate differs from protected release intent")
