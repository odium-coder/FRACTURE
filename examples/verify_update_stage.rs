// Safe metadata/ZIP data verification fixture. No execution/extraction or disk writes.
use odium_fileguard::updates::{self,Installed,Version,Component,APP_VERSION};
use std::{fs::File,io::{self,Read}};
fn main()->Result<(),Box<dyn std::error::Error>>{
 let mut args=std::env::args().skip(1);let path=args.next().ok_or("metadata JSON")?;let zip=args.next().ok_or("ZIP file")?;
 let mut b=vec![];File::open(path)?.take((updates::MAX_BODY+1)as u64).read_to_end(&mut b)?;
 let cat=updates::parse(&b,Component::App).map_err(|e|format!("{e:?}"))?;
 let old=Installed::Version(Version([0,6,4,1]));
 let p=cat.available_portable(old).ok_or("expected update for old version")?;
 p.verify(File::open(zip)?,io::sink()).map_err(|e|format!("{e:?}"))?;
 assert!(cat.action(old,Component::App,None).is_none());assert!(cat.available_portable(Installed::Version(APP_VERSION)).is_none());
 println!("OLD v0.6.4.1 -> {} | bytes={} | SHA256 verified={} | stage={} | install=blocked",p.version(),p.size(),p.digest(),p.stage_name());
 println!("Current v{APP_VERSION}: no downgrade. No archive extraction or execution.");
 Ok(())
}
