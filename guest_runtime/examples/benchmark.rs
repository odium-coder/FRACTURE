use fracture_fixed_guest_runtime::{FixedGuest,Key};
use std::time::Instant;
fn main()->Result<(),Box<dyn std::error::Error>>{
    let mut g=FixedGuest::new_graphics()?;
    let now=Instant::now();let s=g.run()?;println!("boot: {:?} / {:.3}ms",s,now.elapsed().as_secs_f64()*1000.0);
    for k in [Key::Graphics,Key::CheckFixture,Key::Journal,Key::About,Key::Text,Key::Graphics,Key::Quit]{
        g.send_key(k)?;let now=Instant::now();let s=g.run()?;println!("{:?}: {:?} / {:.3}ms / {} operations",k,s,now.elapsed().as_secs_f64()*1000.0,g.instructions());
    }
    Ok(())
}
