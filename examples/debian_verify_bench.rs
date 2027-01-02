// Fixed harmless stream of 128 MiB zeros, no file, guest or network.
// Verify the exact streaming implementation and measure actual CPU time.
use odium_fileguard::desktop_verify::{Check,Phase};
use sha2::{Digest,Sha512};
use std::{io::{self,Read},sync::atomic::AtomicBool,time::Instant};
fn main()->io::Result<()>{
 const SIZE:u64=128*1024*1024;
 let mut h=Sha512::new();
 let zero=[0u8;65536];for _ in 0..SIZE/zero.len()as u64{h.update(zero)}let expected=format!("{:x}",h.finalize());
 let c=AtomicBool::new(false);let t=Instant::now();let mut notifications=0;
 let mut final_bytes=0;
 Check::new(&c,|p|{notifications+=1;assert!(p.bytes>=final_bytes);final_bytes=p.bytes}).sha512(io::repeat(0u8).take(SIZE),SIZE,&expected,Phase::Image)?;
 let seconds=t.elapsed().as_secs_f64();
 assert_eq!(final_bytes,SIZE);
 println!("{}",serde_json::json!({"scope":"128 MiB synthetic local zero stream; RAM/CPU benchmark, not laptop drive", "bytes":SIZE,"elapsed_seconds":seconds,"mib_per_second":128./seconds,"reports":notifications,"sha512":expected}));Ok(())
}
