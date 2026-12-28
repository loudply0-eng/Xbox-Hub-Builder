"""Qualified Xbox head transition; imports only public identity gate and normal filesystem APIs."""
from __future__ import annotations
import os, stat, fcntl, hashlib, zipfile, io, urllib.request, subprocess
from release_guard import classify_candidate, verify_original_shaped_package
HOST="https://updates.mahmoudaljuorany.store/stable/"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def public_bytes(filename,data):
    url=HOST+filename
    request=urllib.request.Request(url,headers={"Cache-Control":"no-cache","Accept-Encoding":"identity"})
    with urllib.request.build_opener(NoRedirect).open(request,timeout=60) as response:
        need(response.status==200 and response.geturl()==url,"Public HTTPS response differs")
        d=hashlib.sha256();size=0
        for chunk in iter(lambda:response.read(1024*1024),b""):
            size+=len(chunk);need(size<=len(data),"Public response over expected length");d.update(chunk)
    need(size==len(data) and d.digest()==hashlib.sha256(data).digest(),"Public HTTPS bytes differ")
def exact_file(path,expected=None):
    need(path.is_file() and not path.is_symlink(),"Expected regular exact artifact absent")
    data=path.read_bytes()
    if expected is not None:need(data==expected,"Exact artifact bytes changed")
    return data
def qualified_package(package,metadata):
    need(len(package)==metadata["packageSize"] and hashlib.sha256(package).hexdigest()==metadata["packageSha256"],"Qualified package bytes differ")
    verify_original_shaped_package(package)
    with zipfile.ZipFile(io.BytesIO(package),"r") as z:
        need(hashlib.sha256(z.read("XboxHub.exe")).hexdigest()==metadata["appSha256"],"Qualified app bytes differ")
def promote(config,metadata,header,package,envelope,expected_head,api):
    head=config.stable_dir/"manifest.json"
    exact_file(head,expected_head)
    current=api.verify_manifest_bytes(expected_head); payload=api.verify_manifest_bytes(envelope)
    need(classify_candidate(payload,current,api.load_release_state(config.state_file))=="NEW","Candidate not independently monotonic")
    need(all(payload.get(k)==metadata.get(k) for k in ("version","releaseSequence","packageSha256","packageSize")),"Signed manifest identity differs")
    name=header["originalFileName"]
    need(name==metadata["packageFileName"],"Qualified package name differs")
    qualified_package(package,metadata)
    backup=config.state_file.parent/("manifest-"+hashlib.sha256(expected_head).hexdigest()+".json")
    if backup.exists():exact_file(backup,expected_head)
    else:api.atomic_write_new(backup,expected_head,mode=0o600)
    target=config.stable_dir/name
    if target.exists():exact_file(target,package)
    else:api.atomic_write_new(target,package,mode=0o640)
    public_bytes(name,package);public_bytes("manifest.json",expected_head)
    exact_file(head,expected_head)
    api.assert_current_intent(metadata,api.http_json,api.json_loads_strict)
    ensure_legacy_quiescent()
    api.atomic_replace_bytes(head,envelope,mode=0o640)
    try:
        public_bytes("manifest.json",envelope);public_bytes(name,package)
    except Exception:
        exact_file(head,envelope) # never revert another publisher's head
        ensure_legacy_quiescent()
        api.atomic_replace_bytes(head,expected_head,mode=0o640)
        public_bytes("manifest.json",expected_head)
        raise
    api.write_release_state(config.state_file,payload,metadata)
    return "published"
def run_locked(config,vault,api):
    result=api.latest_candidate_artifact()
    if result is None:return "no-qualified-candidate"
    run,metadata,asset=result
    api.validate_candidate_metadata(metadata)
    head=config.stable_dir/"manifest.json";head_bytes=exact_file(head)
    current=api.verify_manifest_bytes(head_bytes)
    eligible=classify_candidate(metadata,current,api.load_release_state(config.state_file))
    if eligible=="OLDER_OR_RESERVED":return "older-or-reserved-candidate-skipped"
    if eligible=="ALREADY_CURRENT":
        name="XboxHub-"+current["version"]+"-win-x64.zip"
        qualified=exact_file(config.stable_dir/name)
        qualified_package(qualified,metadata)
        public_bytes("manifest.json",head_bytes);public_bytes(name,qualified)
        api.write_release_state(config.state_file,current,metadata)
        return "already-current"
    need(vault is not None,"Original OCI Vault authority required")
    public_bytes("manifest.json",head_bytes)
    old_name="XboxHub-"+current["version"]+"-win-x64.zip"
    old=exact_file(config.stable_dir/old_name)
    need(len(old)==current["packageSize"] and hashlib.sha256(old).hexdigest()==current["packageSha256"],"Current original package differs")
    public_bytes(old_name,old)
    encrypted=api.download_encrypted_package(asset,metadata)
    header,package=api.decrypt_container(encrypted,vault.unwrap_aes_key)
    payload=api.validate_metadata(metadata,header,package)
    qualified_package(package,metadata)
    exact_file(head,head_bytes)
    api.assert_current_intent(metadata,api.http_json,api.json_loads_strict)
    ensure_legacy_quiescent()
    signed=api.make_signed_envelope(payload,vault.sign)
    return promote(config,metadata,header,package,signed,head_bytes,api)
def ensure_legacy_quiescent():
    for unit in ("xboxhub-release-worker.service","xboxhub-release-worker.timer","xboxhub-release-agent.service","xboxhub-release-agent.timer"):
        r=subprocess.run(["systemctl","show",unit,"--property=LoadState,ActiveState,UnitFileState"],capture_output=True,text=True,check=True)
        state=dict(line.split("=",1) for line in r.stdout.splitlines() if "=" in line)
        need(state.get("ActiveState")=="inactive" and (state.get("LoadState")=="not-found" or state.get("UnitFileState") in ("disabled","masked")),"Legacy publisher active or not safely disabled: "+unit)

def run(config,vault,api):
    if not config.auto_publish_enabled:return "publishing-disabled"
    directory=config.state_file.parent
    need(directory.is_dir() and not directory.is_symlink() and not(stat.S_IMODE(directory.stat().st_mode)&0o077),"Private state directory not configured")
    fd=os.open(directory/".qualified-release.lock",os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        ensure_legacy_quiescent()
        return run_locked(config,vault,api)
    finally:os.close(fd)
