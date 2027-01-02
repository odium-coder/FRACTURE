// Build-time release identity guard. The caller additionally checks an independently
// recorded SHA-256. This checks expected PE architecture and a bounded fixed version
// record in the resource section; it is not a signature or authenticity verifier.
fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
pub fn expected_application(b: &[u8]) -> bool {
    fn inspect(b: &[u8]) -> Option<bool> {
        if !b.starts_with(b"MZ") || b.len() > 32 * 1024 * 1024 { return Some(false); }
        let pe = usize::try_from(u32_at(b, 0x3c)?).ok()?;
        let coff = pe.checked_add(4)?;
        if b.get(pe..coff)? != b"PE\0\0" || u16_at(b,coff)? != 0x8664 { return Some(false); }
        let sections = usize::from(u16_at(b,coff.checked_add(2)?)?);
        let opt_len = usize::from(u16_at(b,coff.checked_add(16)?)?);
        let flags = u16_at(b,coff.checked_add(18)?)?;
        if !(1..=96).contains(&sections) || opt_len < 112 || flags & 2 == 0 || flags & 0x2000 != 0 { return Some(false); }
        let opt = coff.checked_add(20)?;
        if u16_at(b,opt)? != 0x20b { return Some(false); }
        let table = opt.checked_add(opt_len)?;
        let mut found: Option<bool> = None;
        for i in 0..sections {
            let off = table.checked_add(i.checked_mul(40)?)?;
            let s = b.get(off..off.checked_add(40)?)?;
            if &s[0..8] != b".rsrc\0\0\0" { continue; }
            let size = usize::try_from(u32_at(s,16)?).ok()?;
            let raw = usize::try_from(u32_at(s,20)?).ok()?;
            let data = b.get(raw..raw.checked_add(size)?)?;
            for candidate in (0..data.len().saturating_sub(51)).step_by(4) {
                if u32_at(data,candidate)? != 0xfeef04bd || u32_at(data,candidate + 4)? != 0x10000 { continue; }
                // A second fixed version record is ambiguous; require exactly one.
                if found.is_some() { return Some(false); }
                found = Some(u32_at(data,candidate + 8)? == 0x00000006
                    && u32_at(data,candidate + 12)? == 0x00060000
                    && u32_at(data,candidate + 16)? == 0x00000006
                    && u32_at(data,candidate + 20)? == 0x00060000
                    && u32_at(data,candidate + 36)? == 1);
            }
        }
        found
    }
    inspect(b) == Some(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut b = vec![0; 1024];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
        b[128..132].copy_from_slice(b"PE\0\0");
        b[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        b[134..136].copy_from_slice(&1u16.to_le_bytes());
        b[148..150].copy_from_slice(&112u16.to_le_bytes());
        b[150..152].copy_from_slice(&2u16.to_le_bytes());
        b[152..154].copy_from_slice(&0x20bu16.to_le_bytes());
        b[264..272].copy_from_slice(b".rsrc\0\0\0");
        b[280..284].copy_from_slice(&512u32.to_le_bytes());
        b[284..288].copy_from_slice(&512u32.to_le_bytes());
        for (o,n) in [(0,0xfeef04bdu32),(4,0x10000),(8,6),(12,0x00060000),(16,6),(20,0x00060000),(36,1)] {
            b[600+o..604+o].copy_from_slice(&n.to_le_bytes());
        }
        b
    }
    #[test] fn exact_version_only() {
        let mut x = fixture();
        assert!(expected_application(&x));
        // Immediately prior preview, and internally inconsistent versions, are rejected.
        x[612..616].copy_from_slice(&0x00050003u32.to_le_bytes());
        assert!(!expected_application(&x));
        x[620..624].copy_from_slice(&0x00050003u32.to_le_bytes());
        assert!(!expected_application(&x));
        x[612..616].copy_from_slice(&0x00040003u32.to_le_bytes());
        assert!(!expected_application(&x));
        x[612..616].copy_from_slice(&0x00060000u32.to_le_bytes());
        assert!(!expected_application(&x));
    }
    #[test] fn truncation_and_architecture_fail() {
        let mut x = fixture();
        assert!(!expected_application(&x[..800]));
        x[132..134].copy_from_slice(&0x14cu16.to_le_bytes());
        assert!(!expected_application(&x));
    }
    #[test] fn ambiguous_or_library_fail() {
        let mut x = fixture();
        let copy = x[600..652].to_vec();
        x[680..732].copy_from_slice(&copy);
        assert!(!expected_application(&x));
        x[680..732].fill(0);
        x[150..152].copy_from_slice(&0x2002u16.to_le_bytes());
        assert!(!expected_application(&x));
    }
}
