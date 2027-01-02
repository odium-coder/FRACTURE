"""Bounded parser-only fixtures; no network, package install, or fake signature."""
import datetime as dt
import email.utils
import lzma
import os
from pathlib import Path
import tempfile
import unittest
from verify_local_hello_chain import copy_fixed
from verify_debian_hello_pin import (
    ARCHIVE_FPR, STABLE_FPR, KEYRINGS, INRELEASE, INDEX, PACKAGE_REL,
    PACKAGE_SHA256, PACKAGE_SIZE, check_keyring, package_stanza, public_ipv4,
    release_record, request
)
H = "a" * 64
class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(prefix="fracture-debian-qa-")
        self.d = Path(self.t.name)
    def tearDown(self): self.t.cleanup()
    def release(self, **fields):
        now=dt.datetime.now(dt.timezone.utc)
        record={
            "Origin":"Debian","Suite":"stable","Codename":"trixie",
            "Date":email.utils.format_datetime(now),
            "Valid-Until":email.utils.format_datetime(now+dt.timedelta(days=1)),
        }
        record.update(fields)
        r=self.d/"release";r.write_text("\n".join(f"{k}: {v}" for k,v in record.items())+
            f"\nSHA256:\n {H} 1234 {INDEX}\n",encoding="utf-8")
        return r
    def index(self,**changes):
        fields={"Package":"hello","Version":"2.10-5","Architecture":"amd64","Depends":"libc6 (>= 2.38)",
                "Filename":PACKAGE_REL,"Size":str(PACKAGE_SIZE),"SHA256":PACKAGE_SHA256}
        fields.update(changes)
        p=self.d/"index.xz";p.write_bytes(lzma.compress(("\n".join(f"{k}: {v}" for k,v in fields.items())+"\n\n").encode()))
        return p
    def test_exact_signed_content_shape_parser_only(self):
        p=self.release();h,n,meta=release_record(p)
        self.assertEqual((h,n,meta["codename"]),(H,1234,"trixie"))
        self.assertEqual(package_stanza(self.index())["SHA256"],PACKAGE_SHA256)
    def test_release_rejects_wrong_distribution_and_expired(self):
        for k,v in [("Origin","Not Debian"),("Suite","unstable"),("Codename","bookworm"),
                    ("Date",email.utils.format_datetime(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=91))),
                    ("Date",email.utils.format_datetime(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=2))),
                    ("Valid-Until",email.utils.format_datetime(dt.datetime.now(dt.timezone.utc)-dt.timedelta(seconds=1)))]:
            with self.subTest(k=k),self.assertRaises(ValueError):release_record(self.release(**{k:v}))
    def test_release_rejects_duplicate_index_hash_and_bounds(self):
        p=self.release();b=p.read_text()
        for tail in [b+"Origin: Debian\n",b+f" {H} 1234 {INDEX}\n",
                     b.replace(H,"x"*64),b.replace(" 1234 "," 999999999 "),
                     b.replace("SHA256:","SHA1:")]:
            p.write_text(tail)
            with self.assertRaises(ValueError):release_record(p)
    def test_package_rejects_wrong_metadata(self):
        for k,v in [("Filename","pool/main/h/hello/other.deb"),("Size","53229"),("SHA256","0"*64),
                    ("Depends","other"),("Version","2.10-6"),("Architecture","i386")]:
            with self.subTest(k=k),self.assertRaises(ValueError):package_stanza(self.index(**{k:v}))
    def test_package_rejects_duplicate_or_malformed_fields(self):
        p=self.index();raw=lzma.decompress(p.read_bytes())
        for b in [raw+raw,raw.replace(b"Package: hello\n",b"Package: hello\nPackage: hello\n"),
                  b"Invalid stanza\n\n",raw.replace(b"SHA256:",b"No-colon")]:
            p.write_bytes(lzma.compress(b))
            with self.assertRaises(ValueError):package_stanza(p)
    def test_public_ipv4_and_no_arbitrary_fetch(self):
        for ip in ["127.0.0.1","10.0.2.2","100.64.0.1","169.254.169.254","192.168.1.1",
                   "172.16.0.1","198.18.0.1","224.0.0.1","0.0.0.0","::1","::ffff:8.8.8.8"]:
            self.assertFalse(public_ipv4(ip),ip)
        self.assertTrue(public_ipv4("146.75.10.132"))
        out=self.d/"never-created"
        for path,ip in [("https://evil.invalid/","146.75.10.132"),("/debian/pool/../../secret","146.75.10.132"),
                        (INRELEASE+"?upload=x","146.75.10.132"),(INRELEASE,"127.0.0.1")]:
            with self.assertRaises(ValueError):request(path,ip,out,100)
        self.assertFalse(out.exists())
    def test_offline_owned_copy_caps_links_and_existing_output(self):
        src=self.d/"source";dst=self.d/"destination";src.mkdir();dst.mkdir()
        p=src/"InRelease";p.write_bytes(b"synthetic metadata")
        out=copy_fixed(src,dst,"InRelease",100);self.assertEqual(out.read_bytes(),p.read_bytes())
        with self.assertRaises(ValueError):copy_fixed(src,dst,"InRelease",100)
        (src/"Packages.xz").write_bytes(b"x"*101)
        with self.assertRaises(ValueError):copy_fixed(src,dst,"Packages.xz",100)
        (src/"hello_2.10-5_amd64.deb").symlink_to(p)
        with self.assertRaises(ValueError):copy_fixed(src,dst,"hello_2.10-5_amd64.deb",100)
        (src/"hello_2.10-5_amd64.deb").unlink()
        os.link(p,src/"hello_2.10-5_amd64.deb")
        with self.assertRaises(ValueError):copy_fixed(src,dst,"hello_2.10-5_amd64.deb",100)
        self.assertFalse((dst/"hello_2.10-5_amd64.deb").exists())
    def test_local_trusted_keyring_primary_fingerprints(self):
        # Actual local distro public key metadata, NOT a repository signature.
        for path,fpr in zip(KEYRINGS,(ARCHIVE_FPR,STABLE_FPR)):check_keyring(path,fpr,self.d)
        with self.assertRaises(ValueError):check_keyring(KEYRINGS[0],STABLE_FPR,self.d)
if __name__=="__main__":unittest.main(verbosity=2)
