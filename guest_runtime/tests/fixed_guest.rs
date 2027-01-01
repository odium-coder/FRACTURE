use fracture_fixed_guest_runtime::{FixedGuest,Key,State};
fn bytes(g:&FixedGuest)->Vec<u8>{g.screen().iter().flat_map(|c|[c.character,c.attribute]).collect()}
#[test]
fn exact_guest_overview_fixture_journal_about_halt(){
    let mut v=FixedGuest::new().unwrap();
    assert_eq!(v.run().unwrap(),State::WaitingForKey);
    assert!(v.screen_ascii().contains("ACTIVE / BOOTED"));
    v.send_key(Key::CheckFixture).unwrap();
    assert_eq!(v.run().unwrap(),State::WaitingForKey);
    assert!(v.screen_ascii().contains("EMBEDDED DATA CHECK PASSED"));
    v.send_key(Key::Journal).unwrap();v.run().unwrap();
    assert!(v.screen_ascii().contains("Embedded 16-byte checksum matched"));
    assert!(v.screen_ascii().contains("Guest entry reached"));
    v.send_key(Key::About).unwrap();v.run().unwrap();
    assert!(v.screen_ascii().contains("cannot run Win32"));
    v.send_key(Key::Quit).unwrap();assert_eq!(v.run().unwrap(),State::Halted);
    assert!(v.screen_ascii().contains("SESSION HALTED"));
    assert!(v.send_key(Key::Home).is_err());
    let end=bytes(&v);assert_eq!(v.run().unwrap(),State::Halted);assert_eq!(bytes(&v),end);
}
#[test]
fn fresh_guest_resets_local_state(){
    let mut v=FixedGuest::new().unwrap();
    v.run().unwrap();v.send_key(Key::CheckFixture).unwrap();v.run().unwrap();
    drop(v);
    let mut r=FixedGuest::new().unwrap();r.run().unwrap();r.send_key(Key::Journal).unwrap();r.run().unwrap();
    assert!(!r.screen_ascii().contains("Embedded 16-byte checksum matched"));
}
#[test]
fn differential_qemu_framebuffer(){
    let folder=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/qemu-proof");
    let mut v=FixedGuest::new().unwrap();
    let check=|v:&FixedGuest,n:&str|assert_eq!(bytes(v),std::fs::read(folder.join(n)).unwrap(),"frame {n}");
    v.run().unwrap();check(&v,"01-overview.vga");
    v.send_key(Key::CheckFixture).unwrap();v.run().unwrap();check(&v,"03-workspace.vga");
    v.send_key(Key::Journal).unwrap();v.run().unwrap();check(&v,"04-journal.vga");
    v.send_key(Key::About).unwrap();v.run().unwrap();check(&v,"05-about.vga");
    v.send_key(Key::Home).unwrap();v.run().unwrap();check(&v,"06-return-overview.vga");
    for k in [Key::CheckFixture,Key::About,Key::Home,Key::CheckFixture,Key::About,Key::Home,Key::CheckFixture,Key::Journal]{
        v.send_key(k).unwrap();v.run().unwrap();
    }
    check(&v,"07-ring-truncation.vga");
    v.send_key(Key::Quit).unwrap();v.run().unwrap();check(&v,"08-halted.vga");
}
#[test]
fn graphics_guest_actual_mode_fixture_and_halt(){
    let mut v=FixedGuest::new_graphics().unwrap();
    assert_eq!(v.run().unwrap(),State::WaitingForKey);
    assert!(v.graphics_frame().is_none());
    v.send_key(Key::Graphics).unwrap();
    assert_eq!(v.run().unwrap(),State::WaitingForKey);
    let overview=v.graphics_frame().expect("Mode 13");
    assert_eq!(overview.pixels.len(),64_000);assert_eq!(overview.width,320);
    // Genuine QEMU RGB output from the same programmed six-bit DAC values.
    for (i,c) in [(0,[15,15,16]),(1,[23,23,24]),(2,[31,32,40]),(3,[55,63,71]),(4,[159,167,168]),(5,[232,239,239]),(6,[119,215,200]),(7,[231,191,111]),(10,[136,208,151])]{
        assert_eq!(overview.palette[i],c);
    }
    assert!(overview.pixels.iter().any(|&i|i!=0));
    for k in [Key::CheckFixture,Key::Journal,Key::About,Key::Home] {
        v.send_key(k).unwrap();assert_eq!(v.run().unwrap(),State::WaitingForKey);
        assert!(v.graphics_frame().is_some());
    }
    assert_eq!(v.graphics_frame().unwrap().pixels,overview.pixels);
    v.send_key(Key::Text).unwrap();v.run().unwrap();
    assert!(v.graphics_frame().is_none());
    assert!(v.screen_ascii().contains("ACTIVE / BOOTED"));
    v.send_key(Key::Graphics).unwrap();v.run().unwrap();assert!(v.graphics_frame().is_some());
    v.send_key(Key::Quit).unwrap();assert_eq!(v.run().unwrap(),State::Halted);
    assert!(v.graphics_frame().is_some());
}
#[test]
fn differential_qemu_graphical_framebuffers(){
    let folder=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/qemu-graphics-proof");
    let mut v=FixedGuest::new_graphics().unwrap();
    let check=|v:&FixedGuest,n:&str|{
        let actual=v.graphics_frame().map_or_else(||bytes(v),|frame|frame.pixels);
        let expected=std::fs::read(folder.join(n)).unwrap();
        assert_eq!(actual.len(),expected.len(),"length {n}");
        if actual!=expected{
            let diff=actual.iter().zip(expected.iter()).position(|(a,b)|a!=b).unwrap();
            panic!("frame {n} mismatch at {diff}: {} != {}",actual[diff],expected[diff]);
        }
    };
    v.run().unwrap();check(&v,"01-text-boot.vga");
    for (k,n) in [(Key::Graphics,"02-graphic-overview"),(Key::CheckFixture,"04-graphic-fixture"),(Key::Journal,"05-graphic-journal"),(Key::About,"06-graphic-about"),(Key::Text,"07-restored-text"),(Key::Graphics,"08-restored-graphics"),(Key::Journal,"09-preserved-journal")]{
        v.send_key(k).unwrap();v.run().unwrap();check(&v,&format!("{n}.vga"));
    }
    for _ in 0..5{for k in [Key::CheckFixture,Key::About] {v.send_key(k).unwrap();v.run().unwrap();}}
    v.send_key(Key::Journal).unwrap();v.run().unwrap();check(&v,"10-bounded-journal.vga");
    v.send_key(Key::Quit).unwrap();v.run().unwrap();check(&v,"11-graphic-halted.vga");
}
