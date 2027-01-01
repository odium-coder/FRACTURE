#!/usr/bin/env python3
"""Execute pure layout functions from the exact Win32 source; no GUI claims."""
from pathlib import Path
import os,subprocess,tempfile
root=Path(__file__).resolve().parents[1]
s=(root/'src/win.rs').read_text();u=(root/'installer/src/ui.rs').read_text()
def sec(t,a,b):
    i=t.index(a);j=t.index(b,i+len(a));return t[i:j]
out='#![allow(dead_code)]\n#[derive(Clone,Copy)] struct RECT{left:i32,top:i32,right:i32,bottom:i32}\n'
out+=sec(s,'const PICK: usize','const WID: i32')
out+=sec(s,'#[derive(Clone, Copy, PartialEq, Eq)]\nenum Page','#[derive(Clone, Copy)]\nstruct NavMotion')
out+=sec(s,'const LAB_CARD_COUNT: usize','fn lab_notice_text')
out+=sec(s,'#[derive(Clone, Copy)]\nstruct Layout','// Animated hover only')
dp=(root/'src/debian_provision.rs').read_text()
out+='mod dp {\n'+sec(dp,'#[derive(Clone,Copy,Debug,Eq,PartialEq)]\npub struct Layout','#[cfg(test)]')+'\n}\n'

for name in ('lab_controls_are_distinct_bounded_and_never_enable_guest_actions','centered_debian_and_secondary_navigation_do_not_overlap','settings_controls_and_engine_cards_have_nonoverlapping_layouts','home_actions_fit_and_split_layouts_preserve_access_to_updates'):
    i=s.index('    #[test]\n    fn '+name);j=s.index('\n    #[test]',i+12);out+=s[i:j]+'\n'
out+=sec(u,'fn toggle_group(', 'fn measure_text(')
out+='fn scale(dpi:u32,v:i32)->i32{(dpi as i32*v+48)/96}\n'
out+=u[u.index('#[cfg(test)]\nmod polish_tests'):]
out+='''
#[test]
fn sweep_all_control_groups_at_layout_breakpoints() {
 let nav=[N_ANALYSIS,N_REPORT,N_BEHAVIOR,N_SETTINGS];
 let pages=[(Page::Analysis,vec![PICK,SCAN,AV,BATCH_PICK,RESET]),(Page::Report,vec![DETAILS,SAVE,IMPORT,VT_LOOKUP]),(Page::Behavior,vec![DESKTOP_CHECK,DESKTOP_OPEN,LAB_CHECK,LAB_START,UPDATE_DESKTOP,LAB_PROTOCOL_TEST]),(Page::Settings,vec![LANGUAGE,DETAILS,SAVE,IMPORT,VT_LOOKUP,CLEAR_RECENT,AUTO_AV,UPDATE_AUTO,UPDATE_APP,ENGINE_CHECK])];
 for w in [420,479,480,509,510,583,584,619,620,639,640,719,720,819,820,849,850,899,900,1049,1050,1199,1200,1366,1920] {
  for h in [320,339,340,349,350,389,390,395,396,439,440,454,455,459,460,479,480,519,520,559,560,600,720,780,1080] {
   for (page,ids) in &pages{
    let l=Layout::new(w,h,*page);
    let mut all:Vec<_>=nav.iter().chain(ids.iter()).map(|id|l.control(*id).unwrap()).collect();
    if let Some(update)=l.control(UPDATE_SIDEBAR){assert!(update.0+update.2<=l.sidebar&&update.1+update.3<=h-24);all.push(update);}
    for i in 0..all.len(){let a=all[i];assert!(a.2>0&&a.3>0&&a.0>=0&&a.0+a.2<=w&&a.1>=0&&a.1+a.3<=h,"{w}x{h} {a:?}");
      for b in &all[i+1..]{assert!(a.0+a.2<=b.0||b.0+b.2<=a.0||a.1+a.3<=b.1||b.1+b.3<=a.1,"{w}x{h} {a:?} {b:?}");}}
    let head=match page{Page::Settings=>l.settings_header_height(),Page::Behavior=>l.lab_header_height(),_=>42};
    assert!(l.report_top+head<l.bottom,"report {w}x{h} top {} head {head} bottom {}",l.report_top,l.bottom);
   }
  }
 }
}
'''
with tempfile.TemporaryDirectory() as d:
    p=Path(d); f=p/'native_layout.rs'; f.write_text(out)
    subprocess.run([os.getenv('RUSTC','rustc'),'--edition','2024','--test',str(f),'-o',str(p/'layout-test')],check=True)
    subprocess.run([str(p/'layout-test')],check=True)
