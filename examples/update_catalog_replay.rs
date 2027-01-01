//! Independent deterministic replay with the public release catalog observed
//! before 0.6.5.2 publication and our exact previously published Portable ZIP.
//! Both inputs are inert data; no network access, extraction, install or launch.
use odium_fileguard::updates::{self, Component, Installed, Version};
use std::{fs::File, io::{self,Read}};
fn main() -> Result<(),Box<dyn std::error::Error>> {
    let args:Vec<_>=std::env::args_os().skip(1).collect();
    if args.len()!=2 {return Err("usage: update_catalog_replay catalog.json known-v0.6.5.1-portable.zip".into())}
    let mut body=Vec::new();
    File::open(&args[0])?.take(updates::MAX_BODY as u64+1).read_to_end(&mut body)?;
    let c=updates::parse(&body,Component::App).map_err(|e|format!("catalog rejected: {e:?}"))?;
    let latest=c.latest.as_ref().ok_or("no release metadata")?;
    assert_eq!(latest.tag,"v0.6.5.1");assert!(latest.preview);
    let p=c.available_portable(Installed::Version(Version([0,6,4,3]))).ok_or("previous version not offered update data")?;
    assert_eq!(p.name(),"FRACTURE-v0.6.5.1-Portable-x64.zip");
    assert_eq!(p.digest(),"b52d3894d64397b15983f5195d88d2650ce77a56a93fd1399f8a448a2bc09b09");
    assert_eq!(p.size(),1_266_108);
    assert!(c.available_portable(Installed::Version(updates::APP_VERSION)).is_none());
    assert!(c.available_portable(Installed::Unknown).is_none());
    assert!(c.available_signed(Installed::Version(Version([0,6,4,3]))).is_none(), "unsigned staging-only release must not authorize managed installation");
    assert!(c.action(Installed::Version(Version([0,6,4,3])),Component::App,Some("CN=Example")).is_none());
    let mut bytes=Vec::new();
    File::open(&args[1])?.take(p.size()+1).read_to_end(&mut bytes)?;
    p.verify(bytes.as_slice(),io::sink()).map_err(|e|format!("exact release verification failed: {e:?}"))?;
    assert_eq!(bytes.len() as u64,p.size());
    let last=bytes.len()-1;bytes[last]^=1;
    assert!(p.verify(bytes.as_slice(),io::sink()).is_err());
    assert!(p.verify(&bytes[..bytes.len()-1],io::sink()).is_err());
    println!("PASS: actual public release catalog replay; exact known Portable SHA/size validated; no current/unknown downgrade; modified/truncated bytes rejected; no signed managed candidate for the older unsigned metadata; no network or archive execution.");
    Ok(())
}
