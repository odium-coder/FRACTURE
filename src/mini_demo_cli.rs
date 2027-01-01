//! Independent fixed-guest self-test. No caller-supplied guest or input files.
use fracture_fixed_guest_runtime::{FixedGuest,Key,State};
use odium_fileguard::locale::Lang;
use sha2::{Digest,Sha256};
use std::{fmt::Write as _,io,path::Path};

fn frame_hash(g:&FixedGuest)->String{
    let bytes=if let Some(f)=g.graphics_frame(){f.pixels}else{
        g.screen().into_iter().flat_map(|c|[c.character,c.attribute]).collect()
    };
    format!("{:x}",Sha256::digest(bytes))
}
pub fn check(out:&Path,l:Lang)->io::Result<()>{
    super::validate_output_name(out)?;
    let mut guest=FixedGuest::new_graphics().map_err(io::Error::other)?;
    let mut log=format!("{}\n\n{}\n",l.t("FRACTURE MINI OS — ПРОВЕРКА ВСТРОЕННОГО ГОСТЯ","FRACTURE MINI OS — FIXED GUEST SELF-TEST"),l.t("Исполняется только собственный неизменяемый гостевой образ. Это не Windows и не проверка неизвестного файла.","Only the original immutable guest image is executed. This is not Windows or unknown-file analysis."));
    let checks=[
        (None, l.t("Загрузка (текст)", "Boot (text)"), State::WaitingForKey,"bca323cbf3989cfde9013b36a7eab382717cc7df479e8df269d91b0e1bb858de"),
        (Some(Key::Graphics), l.t("Графический режим", "Graphic mode"),State::WaitingForKey,"206d7424e770fdba396e32120f964b0af568925bad0c5c95b40ec35cbafe7742"),
        (Some(Key::CheckFixture),l.t("Встроенный файл", "Embedded fixture"),State::WaitingForKey,"9baf89fa7c85510667dc1ac7bac785d1d43f9dcbb530ec2d360843d7d9785980"),
        (Some(Key::Journal),l.t("Журнал гостя", "Guest journal"),State::WaitingForKey,"bb3b6acca9ba4d2157dca4d7c407c78fd4595d7625813291a069518bbb371bac"),
        (Some(Key::Quit),l.t("Остановка и очистка локального состояния", "Halt and local state cleanup"),State::Halted,"c521d8ae2f9aadc239938907f76037e8928cd1cc30d24b79f4e8b38026456276")
    ];
    for (i,(key,name,want,expected)) in checks.into_iter().enumerate(){
        if let Some(key)=key{guest.send_key(key).map_err(io::Error::other)?;}
        let got=guest.run().map_err(io::Error::other)?;
        let hash=frame_hash(&guest);
        if got!=want || hash!=expected {
            return Err(io::Error::other(format!("fixed guest frame {} mismatch",i+1)));
        }
        let _=writeln!(log,"{}. {}: OK\n   SHA-256 {}",i+1,name,hash);
    }
    if guest.send_key(Key::Home).is_ok(){return Err(io::Error::other("halted guest accepted input"))}
    let _=writeln!(log,"\n{}: {}",l.t("Выполнено виртуальных операций","Executed virtual operations"),guest.instructions());
    drop(guest);
    let _=writeln!(log,"{}\n{}",l.t("5/5 кадров совпали с независимым реальным QEMU-прогоном. Память гостя логически освобождена.","5/5 frames matched the independent real QEMU run. Guest memory logically released."),l.t("Это результат тестового гостя, а не подтверждение физического стирания, изоляции или безопасности стороннего файла.","This is a fixed-guest test result, not proof of physical erasure, isolation or external file safety."));
    super::write_report(out,&log)
}
