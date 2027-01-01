#!/usr/bin/env python3
"""Offline regression: execute the actual Win32 client's pure Rust geometry."""
from pathlib import Path
import os,re,subprocess,tempfile
src=(Path(__file__).resolve().parents[1]/'src/win.rs').read_text()
def section(a,b):
 return src[src.index(a):src.index(b,src.index(a))]
ids=section('const PICK: usize','const WID: i32')
page=section('#[derive(Clone, Copy, PartialEq, Eq)]\nenum Page', '#[derive(Clone, Copy)]\nstruct NavMotion')
layout=section('#[derive(Clone, Copy)]\nstruct Layout', '// Animated hover only')
cards=re.search(r'^const LAB_CARD_COUNT: usize = \d+;',src,re.M).group(0)
checks=r'''
fn intersects(a:(i32,i32,i32,i32),b:(i32,i32,i32,i32))->bool{a.0<b.0+b.2&&b.0<a.0+a.2&&a.1<b.1+b.3&&b.1<a.1+a.3}
fn main(){
 let sizes=[(420,320),(480,340),(584,396),(640,460),(720,480),(900,600),(1152,720),(1366,768),(1920,1080)];
 let mut n=0;for (w,h) in sizes{
 for (p,id,other) in [(Page::Settings,UPDATE_APP,UPDATE_DESKTOP),(Page::Behavior,UPDATE_DESKTOP,UPDATE_APP)]{
 let g=Layout::new(w,h,p); let r=g.control(id).unwrap();assert!(r.0>=g.left&&r.0+r.2<=g.right&&r.1>=g.body_top&&r.1+r.3<=g.report_top&&r.2>=40&&r.3>=28);
 assert!(g.control(other).is_none());for neighbour in 101..=123{if neighbour!=id {if let Some(a)=g.control(neighbour){assert!(!intersects(a,r),"collision {id}/{neighbour} at {w}x{h}")}}}n+=1;}
 for p in [Page::Analysis,Page::Report]{let g=Layout::new(w,h,p);assert!(g.control(UPDATE_DESKTOP).is_none()&&g.control(UPDATE_APP).is_none());}
 }println!("PASS: {} layout/page checks at {} window sizes; both actual update controls in bounds and separate",n,sizes.len());
}
'''
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp); f=d/'layout.rs'; f.write_text('#![allow(dead_code)]\n'+ids+page+cards+'\n'+layout+checks)
 subprocess.run([os.getenv('RUSTC','rustc'),'--edition','2024',str(f),'-o',str(d/'layout')],check=True)
 subprocess.run([str(d/'layout')],check=True)
