//! Capture actual software guest framebuffer to PPM; only fixed guest.
use fracture_fixed_guest_runtime::{FixedGuest,Key,State};
use std::{fs::OpenOptions,io::Write,path::Path};
fn save(g:&FixedGuest,p:&Path)->Result<(),Box<dyn std::error::Error>>{
    let f=g.graphics_frame().ok_or("guest is not in VGA graphics mode")?;
    let mut dest=OpenOptions::new().write(true).create_new(true).open(p)?;
    write!(dest,"P6\n{} {}\n255\n",f.width,f.height)?;
    for px in f.pixels{dest.write_all(&f.palette[px as usize])?;}
    Ok(())
}
fn main()->Result<(),Box<dyn std::error::Error>>{
    let mut a=std::env::args_os().skip(1);
    let out=a.next().ok_or("usage: capture <existing output directory>")?;
    if a.next().is_some(){return Err("unexpected argument".into())}
    let out=Path::new(&out);
    let mut guest=FixedGuest::new_graphics()?;
    assert_eq!(guest.run()?,State::WaitingForKey);
    for (k,n) in [(Key::Graphics,"overview.ppm"),(Key::CheckFixture,"fixture.ppm"),(Key::Journal,"journal.ppm"),(Key::About,"about.ppm"),(Key::Quit,"halt.ppm")]{
        guest.send_key(k)?;guest.run()?;save(&guest,&out.join(n))?;
    }
    Ok(())
}
