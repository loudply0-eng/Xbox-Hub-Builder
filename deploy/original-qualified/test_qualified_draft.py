"""Focused local tests. No real OCI signer, network, GitHub or release files."""
import unittest, json, base64, os, tempfile
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from release_guard import classify_candidate, OPAQUE_HELPER_SHA256, FLOOR_PACKAGE_SHA256
from qualified_trust import validate_run, assert_current_intent
import qualified_commit

def ident(v,s,d="a"):
    return {"version":v,"releaseSequence":s,"packageSha256":FLOOR_PACKAGE_SHA256 if v=="0.1.13" and s==5 else d*64}
class GateTests(unittest.TestCase):
    def setUp(self):
        self.run=dict(id=123,head_sha="a"*40,run_attempt=1,status="completed",conclusion="success",head_branch="main",workflow_id=987,path=".github/workflows/xbox-original-qualified-release.yml",event="push",repository={"full_name":"loudply0-eng/Xbox-Hub-Builder"},actor={"id":277810005},triggering_actor={"id":277810005})
        self.metadata=dict(builderRunId=123,builderRunAttempt=1,builderCommit="a"*40,qualificationContract="xbox-original-qualified-v1",originalHelperSha256=OPAQUE_HELPER_SHA256,appSha256="b"*64,encryptedSha256="c"*64,sourceSha="d"*40,version="0.1.14")
        self.intent={"schemaVersion":1,"enabled":True,"sourceSha":"d"*40,"version":"0.1.14"}
    def fake(self,url):
        if "/.github/workflows/" in url:return {"path":".github/workflows/xbox-original-qualified-release.yml","sha":"e"*40}
        return {"path":"release-intent/xbox-stable.json","encoding":"base64","content":base64.b64encode(json.dumps(self.intent).encode()).decode()}
    def test_semantic_floor(self):
        head=ident("0.1.13",5)
        self.assertEqual(classify_candidate(ident("0.1.11",1000011),head),"OLDER_OR_RESERVED")
        self.assertEqual(classify_candidate(ident("0.1.14",1000014),head),"NEW")
        with self.assertRaises(ValueError):classify_candidate(ident("0.1.13",1000013),head)
    def test_rolled_back_or_conflicting_head_refused(self):
        with self.assertRaises(ValueError):classify_candidate(ident("0.1.14",1000014),ident("0.1.12",4))
        with self.assertRaises(ValueError):classify_candidate(ident("0.1.14",1000014),ident("0.1.14",1000014),ident("0.1.15",1000015))
    def test_enrollment_and_current_intent(self):
        with patch.dict(os.environ,{"XBOXHUB_QUALIFIED_WORKFLOW_ID":"987","XBOXHUB_QUALIFIED_WORKFLOW_BLOB_SHA":"e"*40}):
            validate_run(self.run,self.metadata,self.fake,json.loads)
            assert_current_intent(self.metadata,self.fake,json.loads)
            self.intent["enabled"]=False
            with self.assertRaises(RuntimeError):assert_current_intent(self.metadata,self.fake,json.loads)
    def test_wrong_workflow_refused(self):
        with patch.dict(os.environ,{"XBOXHUB_QUALIFIED_WORKFLOW_ID":"428075352","XBOXHUB_QUALIFIED_WORKFLOW_BLOB_SHA":"e"*40}):
            with self.assertRaises(RuntimeError):validate_run(self.run,self.metadata,self.fake,json.loads)
    def test_changed_intent_refused(self):
        self.intent["sourceSha"]="f"*40
        with self.assertRaises(RuntimeError):assert_current_intent(self.metadata,self.fake,json.loads)
    def test_stale_stops_before_signing(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            (p/"manifest.json").write_bytes(b"old-signed-placeholder")
            cfg=SimpleNamespace(stable_dir=p,state_file=p/"state.json")
            candidate=ident("0.1.11",1000011)
            api=SimpleNamespace(latest_candidate_artifact=lambda:({},candidate,{}),validate_candidate_metadata=lambda _:None,verify_manifest_bytes=lambda _:ident("0.1.13",5),load_release_state=lambda _:None)
            # vault omitted: any sign or unwrap would fail. Network must not run.
            with patch("qualified_commit.public_bytes",side_effect=AssertionError("unexpected network")):
                self.assertEqual(qualified_commit.run_locked(cfg,None,api),"older-or-reserved-candidate-skipped")
if __name__=="__main__":unittest.main()
