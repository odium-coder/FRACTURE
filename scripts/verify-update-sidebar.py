#!/usr/bin/env python3
"""Run pure Rust bounds from the actual Win32 UI on Linux. No fake update."""
from pathlib import Path
import os,re,subprocess,tempfile
src=(Path(__file__).resolve().parents[1]/'src/win.rs').read_text()
def extract(a,b): return src[src.index(a):src.index(b,src.index(a))]
ids=extract('const PICK: usize','const WID: i32')
page=extract('#[derive(Clone, Copy, PartialEq, Eq)]\nenum Page', '#[derive(Clone, Copy)]\nstruct NavMotion')
layout=extract('#[derive(Clone, Copy)]\nstruct Layout','// Animated hover only')
cards=re.search(r'^const LAB_CARD_COUNT: usize = \d+;',src,re.M).group(0)
check=r'''
fn overlap(a:(i32,i32,i32,i32),b:(i32,i32,i32,i32))->bool{a.0<b.0+b.2&&b.0<a.0+a.2&&a.1<b.1+b.3&&b.1<a.1+a.3}
fn main(){
 let sizes=[(420,320),(480,340),(584,396),(640,460),(720,480),(900,600),(1200,780),(1366,768),(1920,1080)];let mut n=0;
 for (w,h) in sizes{
  for page in [Page::Analysis,Page::Report,Page::Behavior,Page::Settings]{
   let g=Layout::new(w,h,page);let s=g.control(UPDATE_SIDEBAR).expect("sidebar action visible");
   assert!(s.0>=0&&s.0+s.2<=g.sidebar&&s.1+s.3<=h-24&&s.3>=30);
   for id in [N_ANALYSIS,N_REPORT,N_BEHAVIOR,N_SETTINGS]{assert!(!overlap(s,g.control(id).unwrap()),"overlap at {w}/{h}");}
   if page==Page::Settings{
    let a=g.control(UPDATE_AUTO).unwrap();assert!(a.0>=g.left&&a.0+a.2<=g.right&&a.1+a.3<=g.report_top);
    for id in [LANGUAGE,DETAILS,SAVE,IMPORT,VT_LOOKUP,CLEAR_RECENT,AUTO_AV,UPDATE_APP,ENGINE_CHECK]{assert!(!overlap(a,g.control(id).unwrap()),"settings overlap {id} at {w}/{h}");}
   }else{assert!(g.control(UPDATE_AUTO).is_none());}
   n+=1;
  }
 }
 let g=Layout::new(1200,780,Page::Analysis);
 println!("PASS: {n} layout/page combinations; update rail visible and nonoverlapping; Settings startup switch separate");
 let a=g.control(UPDATE_SIDEBAR).unwrap();println!("SIDEBAR_FIXTURE {} {} {} {} {}",g.sidebar,a.0,a.1,a.2,a.3);
}
'''
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp);f=d/'layout.rs';f.write_text('#![allow(dead_code)]\n'+ids+page+cards+'\n'+layout+check)
 subprocess.run([os.getenv('RUSTC','rustc'),'--edition','2024',str(f),'-o',str(d/'layout')],check=True)
 subprocess.run([str(d/'layout')],check=True)
