#!/usr/bin/env python3
"""Execute pure gating and RAM display logic from the native UI and actual core.
No GUI/runtime execution or readiness claims; synthetic readiness inputs only.
Optional arg points at the actual controller desktop.rs before integration.
"""
from pathlib import Path
import os,re,subprocess,sys,tempfile
root=Path(__file__).resolve().parents[1]
source=(root/'src/win.rs').read_text()
policy=(Path(sys.argv[1]) if len(sys.argv)==2 else root/'src/desktop.rs').read_text()
locale=(root/'src/locale.rs').read_text()
def section(s,a,b):
    start=s.index(a);return s[start:s.index(b,start+len(a))]
constants='\n'.join(re.search(r'^pub const '+n+r'\s*:\s*u32\s*=\s*\d+;',policy,re.M).group() for n in ('MIN_RAM','MAX_RAM','STEP'))
readiness=section(policy,'#[derive(Clone,Copy,Debug,Eq,PartialEq)]\npub enum Readiness','#[derive(Clone,Copy,Debug,Eq,PartialEq)]\npub struct Memory')
lang=section(locale,'#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]\npub enum Lang','#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum Defender')
state=section(source,'#[derive(Clone, Debug, Default, PartialEq, Eq)]\nenum DesktopCheckState','// A completed *read-only* probe')
checks='''
#[test]
fn invalid_states_never_allow_open() {
 for x in [DesktopCheckState::Unchecked,DesktopCheckState::Checking,DesktopCheckState::Interrupted] {assert!(!x.can_open());}
 for r in [DesktopReadiness::RuntimeUnavailable,DesktopReadiness::MediaUnavailable,DesktopReadiness::RamUnavailable] {
   let state=DesktopCheckState::checked(r,vec![2304]); assert!(!state.can_open());
   for lang in [Lang::Ru,Lang::En] { assert!(!state.label(lang).is_empty()); }
 }
 for bad in [vec![],vec![0],vec![MIN_RAM-STEP],vec![MAX_RAM+STEP],vec![MIN_RAM+1],vec![2304,0]] {
   assert!(!DesktopCheckState::checked(DesktopReadiness::Ready,bad).can_open());
 }
}
#[test]
fn actual_range_and_sanitized_display() {
 let all=DesktopCheckState::checked(DesktopReadiness::Ready,(MIN_RAM..=MAX_RAM).step_by(STEP as usize).collect());
 assert!(all.can_open());assert!(all.description(Lang::En).contains(&format!("{MIN_RAM}–{MAX_RAM} MiB step {STEP}")));
 let ready=DesktopCheckState::checked(DesktopReadiness::Ready,vec![4096,2304,2304]);
 assert!(ready.can_open());let en=ready.description(Lang::En);let ru=ready.description(Lang::Ru);
 assert!(en.contains("2304, 4096 MiB")&&ru.contains("2304, 4096 МиБ"));
 assert!(en.contains("not proof of guest boot or isolation security"));
 assert!(ru.contains("не доказательство загрузки гостя или надёжности изоляции"));
}
'''
with tempfile.TemporaryDirectory() as d:
    f=Path(d)/'state.rs';f.write_text('#![allow(dead_code)]\n'+constants+'\n'+readiness+'\nuse Readiness as DesktopReadiness;\n'+lang+'\n'+state+checks)
    exe=Path(d)/'state-test';subprocess.run([os.getenv('RUSTC','rustc'),'--edition','2024','--test',str(f),'-o',str(exe)],check=True);subprocess.run([str(exe)],check=True)
