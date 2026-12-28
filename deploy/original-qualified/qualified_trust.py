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

def current_intent(http_json,json_loads_strict):
    endpoint=f"https://api.github.com/repos/{REPO}/contents/release-intent/xbox-stable.json?ref=main"
    item=http_json(endpoint)
    need(item.get("path")=="release-intent/xbox-stable.json" and item.get("encoding")=="base64","Current protected intent is unavailable")
    raw=base64.b64decode("".join(item.get("content","").split()),validate=True)
    need(len(raw)<=8192,"Current intent exceeds bound")
    pin=json_loads_strict(raw)
    need(pin.get("schemaVersion")==1 and type(pin.get("enabled")) is bool,"Current intent malformed")
    if not pin["enabled"]:return None
    need(isinstance(pin.get("sourceSha"),str) and SHA40.fullmatch(pin["sourceSha"]) and isinstance(pin.get("version"),str),"Current intent identity malformed")
    return pin

def assert_current_intent(metadata,http_json,json_loads_strict):
    pin=current_intent(http_json,json_loads_strict)
    need(pin is not None and pin["sourceSha"]==metadata.get("sourceSha") and pin["version"]==metadata.get("version"),"Protected release intent has changed or been disabled")
    return pin

def bind_run_artifact(run,release_asset,http_json):
    """Bind mutable prerelease archive metadata to GitHub's immutable run artifact record."""
    run_id=run.get("id"); head=run.get("head_sha")
    need(type(run_id) is int and run_id>0 and isinstance(head,str) and SHA40.fullmatch(head),"Run identity malformed")
    record=http_json(f"https://api.github.com/repos/{REPO}/actions/runs/{run_id}/artifacts?per_page=100")
    arts=record.get("artifacts")
    need(record.get("total_count")==1 and isinstance(arts,list) and len(arts)==1,"Exact protected run artifact missing or ambiguous")
    a=arts[0]; provenance=a.get("workflow_run",{})
    digest=a.get("digest"); size=a.get("size_in_bytes")
    need(type(a.get("id")) is int and a["id"]>0 and a.get("name")=="xboxhub-qualified-encrypted-handoff" and a.get("expired") is False and
         isinstance(digest,str) and re.fullmatch(r"sha256:[a-f0-9]{64}",digest) and type(size) is int and 0<size<=838860800 and
         provenance.get("id")==run_id and provenance.get("head_sha")==head,"Protected run artifact provenance missing, expired, or malformed")
    need(release_asset.get("name")=="xboxhub-qualified-handoff.zip" and release_asset.get("digest")==digest and release_asset.get("size")==size,
         "Release archive does not match the protected run's actual output")
    return {"id":a["id"],"digest":digest,"size":size}
