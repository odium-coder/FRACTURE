"""Synthetic parser-only negative tests; actual signature proof is separate."""
import hashlib,lzma,tempfile,unittest
from pathlib import Path
from verify_actual_hello_chain_streamed import (
    signed_plain_record, streamed_record, PREFIX_LIMIT, PHYSICAL_LINE_LIMIT, 
    UNCOMPRESSED_LIMIT, PACKAGE_REL, PACKAGE_SHA256, PACKAGE_SIZE,
)
def sha(b):return hashlib.sha256(b).hexdigest()
def hello(**overrides):
    d={"Package":"hello","Version":"2.10-5","Architecture":"amd64",
       "Depends":"libc6 (>= 2.38)","Filename":PACKAGE_REL,
       "Size":str(PACKAGE_SIZE),"SHA256":PACKAGE_SHA256}
    d.update(overrides)
    return ("\n".join(f"{k}: {v}" for k,v in d.items())+"\n\n").encode()
class StreamTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(prefix="debian-stream-fixture-");self.p=Path(self.t.name)/"index.xz"
    def tearDown(self):self.t.cleanup()
    def verify(self,b,s=None,h=None):
        self.p.write_bytes(lzma.compress(b));return streamed_record(self.p,len(b) if s is None else s,sha(b) if h is None else h)
    def test_authentic_shape_long_unrelated_line_bounded_prefix(self):
        b=b"Package: unrelated\nDescription: "+b"x"*75649+b"\nDepends: "+b"y"*100000+b"\n\n"+hello()
        d,p=self.verify(b)
        self.assertEqual(d["SHA256"],PACKAGE_SHA256)
        self.assertEqual(p["uncompressed_bytes"],len(b));self.assertEqual(p["uncompressed_sha256"],sha(b))
        self.assertEqual(p["physical_lines_over_64KiB"],2);self.assertEqual(p["max_retained_line_prefix_bytes"],PREFIX_LIMIT)
    def test_uncompressed_signed_digest_length_mismatch(self):
        b=hello()
        for s,h in [(len(b)-1,sha(b)),(len(b)+1,sha(b)),(len(b),"0"*64),(UNCOMPRESSED_LIMIT+1,sha(b))]:
            with self.subTest(s=s,h=h[:4]),self.assertRaises(ValueError):self.verify(b,s,h)
    def test_long_or_duplicate_reviewed_pin_field_never_accepted(self):
        b=hello()
        for x in (b+b,hello(Depends="x"*70000),b.replace(b"Package: hello\n",b"Package: hello\nPackage: hello\n"),
                  b.replace(b"SHA256: ",b"SHA256: "+b"0"*64+b"\nSHA256: "),
                  b.replace(b"Depends: libc6 (>= 2.38)\n",b"Depends: libc6 (>= 2.38)\n continuation\n"),
                  hello(Size="53229"),hello(SHA256="0"*64),hello(Filename="pool/unknown.deb")):
            with self.subTest(n=len(x)),self.assertRaises(ValueError):self.verify(x)
    def test_decompression_frame_truncated_or_extra_stream(self):
        b=hello();a=lzma.compress(b)
        for encoded in (a[:-8],a+lzma.compress(b"extra"),a+b"trailing-data"):
            self.p.write_bytes(encoded)
            with self.assertRaises((ValueError,lzma.LZMAError)):streamed_record(self.p,len(b),sha(b))
    def test_absolute_physical_line_bound(self):
        b=b"Package: unrelated\nDescription: "+b"X"*(PHYSICAL_LINE_LIMIT+1)+b"\n\n"+hello()
        with self.assertRaises(ValueError):self.verify(b)
    def test_signed_uncompressed_record_exact_absent_duplicate(self):
        r=self.p.parent/"release";h="a"*64
        valid=f"Origin: Debian\nSHA256:\n {h} 56634892 main/binary-amd64/Packages\n"
        r.write_text(valid);self.assertEqual(signed_plain_record(r),(h,56634892))
        for raw in (valid+f" {h} 56634892 main/binary-amd64/Packages\n",valid.replace("SHA256:","SHA1:"),
                    valid.replace(h,"z"*64),valid.replace("56634892",str(UNCOMPRESSED_LIMIT+1))):
            r.write_text(raw)
            with self.assertRaises(ValueError):signed_plain_record(r)
if __name__=="__main__":unittest.main(verbosity=2)
