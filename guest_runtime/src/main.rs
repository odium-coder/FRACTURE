//! Terminal front end for the immutable demo guest. No user-supplied binaries.
use fracture_fixed_guest_runtime::{FixedGuest,Key,State};
use std::io::{self,Read,Write};
fn main()->Result<(),Box<dyn std::error::Error>> {
    let mut vm=FixedGuest::new()?;
    loop {
        let s=vm.run()?;
        print!("\n{}\n[Executed guest instructions: {} | Fixed educational guest, not Windows or a malware sandbox]\n",vm.screen_ascii(),vm.instructions());
        io::stdout().flush()?;
        if s==State::Halted {break}
        print!("1 Home / 2 Fixture / 3 Journal / 4 About / Q Quit: ");io::stdout().flush()?;
        let mut input=io::stdin().lock();
        let mut selected=None;
        for _ in 0..64 {
            let mut b=[0u8;1];
            if input.read(&mut b)?==0{return Ok(())}
            selected=match b[0]{b'1'=>Some(Key::Home),b'2'=>Some(Key::CheckFixture),b'3'=>Some(Key::Journal),b'4'=>Some(Key::About),b'q'|b'Q'=>Some(Key::Quit),_=>None};
            if selected.is_some(){break}
        }
        vm.send_key(selected.ok_or("unrecognized input budget exceeded")?)?;
    }
    Ok(())
}
