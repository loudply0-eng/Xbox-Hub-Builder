"""Offline regression tests for signed legacy release identities."""
import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import xboxhub_release_agent as agent


class LegacyReleaseSequenceGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.der = cls.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, data):
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())

    def candidate(self, version, package):
        return dict(schemaVersion=1, productId='xbox-hub-for-pc',
            channel='stable', platform='windows', architecture='x64',
            version=version, releaseSequence=agent.release_sequence(version),
            packageFileName=f'XboxHub-{version}-win-x64.zip',
            packageSize=len(package), packageSha256=hashlib.sha256(package).hexdigest(),
            minimumUpdaterVersion='0.1.9', sourceSha='a'*40,
            builderRunId=1, builderRunAttempt=1, title='Offline fixture',
            changes=['Test only'], date='2026-12-24')

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        stable = Path(directory.name)
        self.manifest = stable/'manifest.json'
        self.config = SimpleNamespace(stable_dir=stable,
            state_file=stable/'state.json', auto_publish_enabled=True)
        self.old = b'old-test'
        self.current = self.candidate('0.1.12', self.old)
        self.current['releaseSequence'] = 4
        for name,value in [('RELEASE_PUBLIC_KEY_SPKI_B64',base64.b64encode(self.der).decode()),
            ('RELEASE_KEY_ID','xboxhub-rsa3072-'+hashlib.sha256(self.der).hexdigest()[:16])]:
            p=patch.object(agent,name,value);p.start();self.addCleanup(p.stop)
        self.current_bytes=agent.make_signed_envelope(self.current,self.sign)
        self.manifest.write_bytes(self.current_bytes)
        for name in ('download_encrypted_package','atomic_write_new','atomic_replace_bytes','http_verify_published'):
            p=patch.object(agent,name,side_effect=AssertionError(name));p.start();self.addCleanup(p.stop)
        self.addCleanup(self.assert_unchanged)

    def assert_unchanged(self):
        self.assertEqual(self.manifest.read_bytes(), self.current_bytes)
        self.assertFalse(self.config.state_file.exists())

    def run_candidate(self, meta):
        with patch.object(agent,'latest_candidate_artifact',return_value=({},meta,{})):
            return agent.run_once(self.config,None)

    def publish(self, meta, data):
        return agent.publish_candidate(self.config,meta,
            {'originalFileName':meta['packageFileName']},data,
            agent.make_signed_envelope(meta,self.sign))

    def test_actual_signature_verifies_and_tamper_rejected(self):
        self.assertEqual(agent.verify_existing_manifest(self.manifest),self.current)
        tampered=json.loads(self.current_bytes)
        tampered['payload']=base64.b64encode(json.dumps(
            {**self.current,'version':'0.1.13'}).encode()).decode()
        path=self.manifest.with_name('tampered.json')
        path.write_text(json.dumps(tampered))
        with self.assertRaises(InvalidSignature):
            agent.verify_existing_manifest(path)

    def test_older_semantic_version_skipped_at_both_entrypoints(self):
        meta=self.candidate('0.1.11',b'older')
        self.assertEqual(self.run_candidate(meta),'older-candidate-skipped')
        self.assertEqual(self.publish(meta,b'older'),'older-candidate-skipped')

    def test_same_version_different_package_rejected_at_both_entrypoints(self):
        meta=self.candidate('0.1.12',b'different')
        with self.assertRaisesRegex(RuntimeError,'different package bytes'):
            self.run_candidate(meta)
        with self.assertRaisesRegex(RuntimeError,'different package bytes'):
            self.publish(meta,b'different')

    def test_equal_legacy_identity_preserves_signed_manifest_without_state_rewrite(self):
        meta=self.candidate('0.1.12',self.old)
        (self.config.stable_dir/meta['packageFileName']).write_bytes(self.old)
        with patch.object(agent,'http_verify_published') as verify:
            self.assertEqual(self.run_candidate(meta),'already-current-legacy-sequence')
            self.assertEqual(self.publish(meta,self.old),'already-published-legacy-sequence')
            self.assertEqual(verify.call_count,2)
            for call in verify.call_args_list:
                self.assertEqual(call.args,(self.config.stable_dir,meta['packageFileName'],
                    self.old,self.current_bytes))

    def test_newer_version_requires_normal_vault_and_staged_write(self):
        meta=self.candidate('0.1.13',b'new-test')
        with self.assertRaisesRegex(RuntimeError,'OCI Vault client is required'):
            self.run_candidate(meta)
        with self.assertRaisesRegex(AssertionError,'atomic_write_new'):
            self.publish(meta,b'new-test')

    def test_non_advancing_sequence_and_malformed_current_reject(self):
        with self.assertRaisesRegex(RuntimeError,'does not advance'):
            agent.compare_candidate_to_current({**self.current,'releaseSequence':1000014},
                '0.1.13',1000013,'a'*64)
        with self.assertRaisesRegex(RuntimeError,'malformed'):
            agent.compare_candidate_to_current({**self.current,'releaseSequence':0},
                '0.1.13',1000013,'a'*64)


if __name__ == '__main__':
    unittest.main()
