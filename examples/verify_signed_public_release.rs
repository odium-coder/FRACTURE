//! Positive independent replay of the actual root-signed official .2 data.
//! Uses the production public pin and verifier, never launches an executable.
use odium_fileguard::signed_update::{self, ReleaseVersion, SignedRelease};
use std::{fs::File, io::{self, Read}};
fn bounded(path:&std::ffi::OsStr,max:u64)->io::Result<Vec<u8>>{
    let mut b=Vec::new();File::open(path)?.take(max+1).read_to_end(&mut b)?;
    if b.len()as u64>max{return Err(io::Error::other("release input exceeds bound"))}Ok(b)
}
fn main()->Result<(),Box<dyn std::error::Error>>{
    let args:Vec<_>=std::env::args_os().skip(1).collect();
    if args.len()!=3{return Err("usage: verify_signed_public_release release.manifest release.sig App-x64.exe".into())}
    let m=bounded(&args[0],signed_update::MAX_MANIFEST as u64)?;
    let s=bounded(&args[1],64)?;
    let p=SignedRelease::from_manifest(&m,&s).map_err(|e|format!("signed release rejected: {e:?}"))?;
    assert_eq!(p.version(),ReleaseVersion([0,6,5,2]));
    assert_eq!(p.asset(),"FRACTURE-v0.6.5.2-App-x64.exe");
    p.require_newer(ReleaseVersion([0,6,5,1]),ReleaseVersion([0,6,5,1])).map_err(|e|format!("expected eligible: {e:?}"))?;
    assert!(p.require_newer(ReleaseVersion([0,6,5,2]),ReleaseVersion([0,6,5,1])).is_err());
    assert!(p.require_newer(ReleaseVersion([0,6,5,3]),ReleaseVersion([0,6,5,1])).is_err());
    let mut b=bounded(&args[2],signed_update::MAX_APP)?;
    p.verify_payload(b.as_slice()).map_err(|e|format!("payload rejected: {e:?}"))?;
    let envelope=p.envelope();let round=SignedRelease::from_envelope(&envelope).map_err(|e|format!("envelope rejected: {e:?}"))?;
    assert_eq!(round.sha256(),p.sha256());assert_eq!(round.version(),p.version());assert_eq!(round.size(),p.size());
    let mut bad=s.clone();bad[0]^=1;assert!(SignedRelease::from_manifest(&m,&bad).is_err());
    let mut bad=m.clone();bad.push(b'\n');assert!(SignedRelease::from_manifest(&bad,&s).is_err());
    assert!(p.verify_payload(&b[..b.len()-1]).is_err());
    b[0]^=1;assert!(p.verify_payload(b.as_slice()).is_err());
    println!("PASS: actual production Ed25519 signature, exact raw app digest/size, signed record envelope; tampered signature/manifest/payload and downgrade rejected. No execution.");
    Ok(())
}
