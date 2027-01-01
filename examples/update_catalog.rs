// Metadata-only QA harness: stdin contains bounded release JSON, no network or disk writes.
use std::io::{self,Read};
use odium_fileguard::{locale::Lang,updates::*};
fn main()->Result<(),Box<dyn std::error::Error>>{
 let mut v=Vec::new();io::stdin().take((MAX_BODY+1)as u64).read_to_end(&mut v)?;
 for c in [Component::App,Component::Desktop]{let cat=parse(&v,c).map_err(|e|format!("{e:?}"))?;println!("{}",cat.describe(c,if c==Component::App{Installed::Version(APP_VERSION)}else{Installed::Unknown},Lang::Ru));}Ok(())}
