#!/usr/bin/env python3
"""One-use, exact-byte, encrypted Oracle QA upload. No release/signing path."""
import argparse, base64, hashlib, json, os, pathlib, re, shutil, stat, subprocess, sys, tempfile, time
HOST="152.70.15.170"
KNOWN_HOSTS="152.70.15.170 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx1pw32FUr6NYuO+E240W6KjuXpzfT0V7JcaBmJCYIr\n"
HOST_FP="SHA256:uYEWJ3mMKeiO6iRploQ8L50eaaX8/TAe8GYRHDogc0I"
APPS={
    "ps5":("loudply0-eng/PS5-Windows-Hub-Builder","PS5-Windows-Hub-0.1.7.zip",100*1024*1024),
    "xbox":("loudply0-eng/Xbox-Hub-Builder","XboxHub-0.1.13-win-x64.zip",120*1024*1024)}
class Refuse(Exception): pass
def fail(code): raise Refuse(code)
def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""): h.update(b)
    return h.hexdigest()
def call(args,timeout=60,stdin=None):
    p=subprocess.run([str(x) for x in args],stdin=stdin if stdin is not None else subprocess.DEVNULL,
                     stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
    if p.returncode!=0: fail("SUBPROCESS_REFUSED")
    return p.stdout
def is_reparse(p):
    s=p.lstat()
    return p.is_symlink() or bool(getattr(s,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400))
def exact_file(p,tmp):
    raw=pathlib.Path(p)
    if not raw.is_absolute(): fail("ABSOLUTE_PACKAGE_REQUIRED")
    q=raw.resolve(strict=True)
    if q!=raw or tmp not in q.parents or not q.is_file() or is_reparse(q): fail("UNSAFE_PACKAGE_PATH")
    parent=q.parent
    while parent!=tmp:
        if is_reparse(parent) or not parent.is_dir(): fail("UNSAFE_PACKAGE_PARENT")
        parent=parent.parent
    if is_reparse(tmp) or tmp.resolve(strict=True)!=tmp: fail("UNSAFE_RUNNER_TEMP")
    return q
def private_acl(path,dir=False):
    who=call([pathlib.Path(os.environ["SystemRoot"])/"System32"/"whoami.exe"]).decode("ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9._\\-]{1,200}",who): fail("BAD_RUNNER_IDENTITY")
    grant=who+(":(OI)(CI)(F)" if dir else ":(F)")
    call([pathlib.Path(os.environ["SystemRoot"])/"System32"/"icacls.exe",path,"/inheritance:r","/grant:r",grant])
def tools():
    if os.name!="nt": fail("WINDOWS_REQUIRED")
    system=pathlib.Path(os.environ["SystemRoot"])/"System32"
    openssl=pathlib.Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Git"/"usr"/"bin"/"openssl.exe"
    ssh=system/"OpenSSH"/"ssh.exe"; keygen=system/"OpenSSH"/"ssh-keygen.exe"
    for p in (openssl,ssh,keygen):
        if not p.is_file(): fail("PINNED_WINDOWS_TOOL_MISSING")
    if not call([openssl,"version"]).startswith(b"OpenSSL 3."): fail("OPENSSL_3_REQUIRED")
    return openssl,ssh,keygen
def decode_secret(name,maximum):
    value=os.environ.pop(name,None)
    if not value or len(value)>maximum*2: fail("MISSING_OR_OVERSIZED_INGRESS_INPUT")
    try: b=base64.b64decode(value,validate=True)
    except ValueError: fail("BAD_INGRESS_INPUT_ENCODING")
    if not 0<len(b)<=maximum: fail("BAD_INGRESS_INPUT_SIZE")
    return b
def public_fp(keygen,key):
    fields=call([keygen,"-y","-f",key],timeout=20).split()
    if len(fields)<2 or fields[0]!=b"ssh-ed25519": fail("NOT_EPHEMERAL_ED25519")
    blob=base64.b64decode(fields[1],validate=True)
    if len(blob)!=51 or blob[:15]!=b"\0\0\0\x0bssh-ed25519" or blob[15:19]!=b"\0\0\0\x20": fail("BAD_KEY_BLOB")
    return "SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
def make_frame(cms,frame):
    n=cms.stat().st_size; h=digest(cms)
    with frame.open("xb") as w,cms.open("rb") as r:
        w.write(f"QA_UPLOAD_V1 {n} {h}\n".encode("ascii"));shutil.copyfileobj(r,w,1024*1024)
    return n,h
def parse_receipt(output,args,n,cipher_sha):
    if len(output)>4096: fail("RECEIPT_OVERSIZED")
    try: d=json.loads(output.decode("ascii"))
    except Exception: fail("BAD_UPLOAD_RECEIPT")
    expected={"schema":1,"app":args.app,"status":"VERIFIED_PRIVATE_QA_UPLOAD",
              "plain_bytes":args.size,"plain_sha256":args.sha256,"cipher_bytes":n,
              "cipher_sha256":cipher_sha,"expires_epoch":args.expires,"ssh_closed":True}
    if set(d)!=set(expected)|{"received_epoch"} or any(d.get(k)!=v for k,v in expected.items()): fail("RECEIPT_PIN_OR_CLOSE_MISMATCH")
    if type(d["received_epoch"]) is not int or not 0<d["received_epoch"]<=args.expires: fail("RECEIPT_TIME")
    return d
def upload(a):
    repo,name,cap=APPS[a.app]
    gates={"GITHUB_ACTIONS":"true","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main",
           "GITHUB_REF_PROTECTED":"true","GITHUB_ACTOR":"loudply0-eng","GITHUB_ACTOR_ID":"277810005",
           "GITHUB_TRIGGERING_ACTOR":"loudply0-eng","GITHUB_REPOSITORY":repo,
           "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":a.expected_commit}
    if any(os.environ.get(k)!=v for k,v in gates.items()) or not re.fullmatch(r"[0-9a-f]{40}",a.expected_commit): fail("IMMUTABLE_OWNER_MAIN_GATE")
    if not re.fullmatch(r"[0-9a-f]{64}",a.sha256) or not re.fullmatch(r"[0-9a-f]{64}",a.cert_sha256) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",a.key_fingerprint): fail("MISSING_EXACT_PINS")
    if not 1<=a.size<=cap or not 0<a.expires-int(time.time())<=3600: fail("BAD_SIZE_OR_EXPIRY")
    tmp=pathlib.Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    package=exact_file(a.package,tmp)
    if package.name!=name or package.stat().st_size!=a.size or digest(package)!=a.sha256: fail("PACKAGE_EXACT_PIN_MISMATCH")
    # These are dedicated one-use ingress secrets, not original signing credentials.
    keydata=decode_secret("QA_INGRESS_SSH_PRIVATE_B64",8192)
    certdata=decode_secret("QA_INGRESS_PUBLIC_CERT_B64",16384)
    if any(v.startswith("PS5_QA_") and "_SRC_" in v for v in os.environ): fail("SOURCE_SCOPE_NOT_CLOSED")
    if not keydata.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----") or not keydata.rstrip().endswith(b"-----END OPENSSH PRIVATE KEY-----"): fail("BAD_TEMP_KEY_FORMAT")
    if certdata.count(b"-----BEGIN CERTIFICATE-----")!=1 or not certdata.strip().endswith(b"-----END CERTIFICATE-----"): fail("BAD_TEMP_CERT_FORMAT")
    openssl,ssh,keygen=tools()
    with tempfile.TemporaryDirectory(prefix="hubqa-ingress-",dir=tmp) as t:
        p=pathlib.Path(t);private_acl(p,dir=True)
        key=p/"id_ed25519";cert=p/"recipient.pem";known=p/"known_hosts";empty=p/"empty_ssh";cms=p/"package.cms";frame=p/"frame.bin"
        key.write_bytes(keydata);private_acl(key);del keydata
        cert.write_bytes(certdata);del certdata
        known.write_text(KNOWN_HOSTS,encoding="ascii",newline="\n");empty.write_bytes(b"")
        host_fields=call([keygen,"-lf",known]).decode("ascii").split()
        if len(host_fields)<2 or host_fields[1]!=HOST_FP: fail("SERVER_HOST_KEY_PIN_MISMATCH")
        if public_fp(keygen,key)!=a.key_fingerprint: fail("EPHEMERAL_KEY_PIN_MISMATCH")
        der=call([openssl,"x509","-in",cert,"-outform","DER"])
        if hashlib.sha256(der).hexdigest()!=a.cert_sha256: fail("RECIPIENT_CERT_PIN_MISMATCH")
        call([openssl,"cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-in",package,"-out",cms,cert],timeout=300)
        if digest(package)!=a.sha256 or package.stat().st_size!=a.size: fail("PACKAGE_CHANGED_DURING_ENCRYPTION")
        if not a.size<=cms.stat().st_size<=a.size+65536: fail("CIPHER_BOUND")
        n,cipher_sha=make_frame(cms,frame)
        if int(time.time())>=a.expires: fail("INGRESS_EXPIRED_BEFORE_SSH")
        opts=["-F",empty,"-T","-p","22","-i",key,
              "-o","IdentityAgent=none","-o","IdentitiesOnly=yes","-o","BatchMode=yes",
              "-o","StrictHostKeyChecking=yes","-o","HostKeyAlgorithms=ssh-ed25519",
              "-o","UserKnownHostsFile="+str(known),"-o","GlobalKnownHostsFile="+str(empty),
              "-o","PasswordAuthentication=no","-o","KbdInteractiveAuthentication=no",
              "-o","PreferredAuthentications=publickey","-o","ClearAllForwardings=yes",
              "-o","ForwardAgent=no","-o","ForwardX11=no","-o","ConnectTimeout=15",
              "-o","ServerAliveInterval=20","-o","ServerAliveCountMax=3"]
        with frame.open("rb") as f:
            output=call([ssh,*opts,"opc@"+HOST,"upload-hub-qa-v1"],timeout=min(1250,a.expires-int(time.time())+5),stdin=f)
        receipt=parse_receipt(output,a,n,cipher_sha)
        print("ORACLE_QA_INGRESS_VERIFIED_AND_SSH_CLOSED "+json.dumps(receipt,sort_keys=True,separators=(",",":")),flush=True)
def selftest():
    # Local synthetic-only CMS interoperability/framing; no SSH or server modification.
    openssl,ssh,keygen=tools()
    with tempfile.TemporaryDirectory(prefix="hubqa-cms-dryrun-") as t:
        p=pathlib.Path(t);private_acl(p,dir=True)
        temp_ssh=p/"id_ed25519";known=p/"known_hosts"
        call([keygen,"-q","-t","ed25519","-N","","-f",temp_ssh,"-C","hubqa-synthetic"])
        private_acl(temp_ssh)
        fp=public_fp(keygen,temp_ssh)
        assert call([keygen,"-lf",str(temp_ssh)+".pub"]).decode("ascii").split()[1]==fp
        known.write_text(KNOWN_HOSTS,encoding="ascii",newline="\n")
        assert call([keygen,"-lf",known]).decode("ascii").split()[1]==HOST_FP
        cert=p/"cert.pem";key=p/"key.pem";src=p/"fixture";cms=p/"fixture.cms";out=p/"decoded";frame=p/"frame.bin"
        src.write_bytes(b"synthetic harmless hosted Windows encryption check\0\r\n"*17)
        call([openssl,"req","-x509","-newkey","rsa:3072","-nodes","-days","1","-subj","/CN=Hub QA Windows Synthetic","-keyout",key,"-out",cert])
        call([openssl,"cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-in",src,"-out",cms,cert])
        call([openssl,"cms","-decrypt","-binary","-inform","DER","-in",cms,"-recip",cert,"-inkey",key,"-out",out])
        assert src.read_bytes()==out.read_bytes()
        n,h=make_frame(cms,frame);assert frame.read_bytes()==f"QA_UPLOAD_V1 {n} {h}\n".encode("ascii")+cms.read_bytes()
    print("WINDOWS_GIT_OPENSSL_CMS_AES256GCM_BINARY_FRAME_SSH_KEY_ACL_HOST_PIN_SYNTHETIC_PASS")
def main():
    if sys.argv[1:]==["--selftest"]: selftest();return
    p=argparse.ArgumentParser()
    p.add_argument("--app",choices=APPS,required=True);p.add_argument("--package",required=True)
    p.add_argument("--sha256",required=True);p.add_argument("--size",type=int,required=True);p.add_argument("--expires",type=int,required=True)
    p.add_argument("--key-fingerprint",required=True);p.add_argument("--cert-sha256",required=True);p.add_argument("--expected-commit",required=True)
    a=p.parse_args();upload(a)
if __name__=="__main__":
    try:main()
    except Refuse as e: print("ORACLE_QA_INGRESS_REFUSED_"+str(e),flush=True);sys.exit(61)
    except Exception: print("ORACLE_QA_INGRESS_FAILED_CLOSED",flush=True);sys.exit(62)
