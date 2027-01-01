#![forbid(unsafe_code)]
//! A tiny software interpreter for the author's immutable FRACTURE demonstration
//! guest. This is not a general PC emulator, Windows runtime, or malware sandbox.
//! No host resources are exposed by its virtual CPU or BIOS.
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, fmt};

const MEMORY_SIZE: usize = 1024 * 1024;
const VGA_TEXT: usize = 0xb8000;
const VGA_BYTES: usize = 80 * 25 * 2;
const VGA_GRAPHICS: usize = 0xa0000;
const GRAPHICS_BYTES: usize = 320*200;
const START_IP: u16 = 0x7c00;
const SLICE_BUDGET: u64 = 1_000_000;
const SESSION_BUDGET: u64 = 12_000_000;
const CF: u16 = 1;
const ZF: u16 = 1 << 6;
const DF: u16 = 1 << 10;
const fn floppy(sectors:&[u8;8704])->[u8;1_474_560] {
    let mut image=[0;1_474_560];
    let mut i=0;
    while i<sectors.len(){image[i]=sectors[i];i+=1;}
    image
}
static TEXT_DISK:[u8;1_474_560]=floppy(include_bytes!("../fixed/fms.sectors"));
const TEXT_PIN: &str = include_str!("../fixed/image.sha256");
static GRAPHICS_DISK:[u8;1_474_560]=floppy(include_bytes!("../fixed/fms-graphics.sectors"));
const GRAPHICS_PIN: &str = include_str!("../fixed/graphics.sha256");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key { Home, CheckFixture, Journal, About, Graphics, Text, Quit }
impl Key {
    fn ascii(self) -> u8 { match self { Self::Home=>b'1', Self::CheckFixture=>b'2', Self::Journal=>b'3', Self::About=>b'4', Self::Graphics=>b'g', Self::Text=>b't', Self::Quit=>b'q' } }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { WaitingForKey, Halted }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault { pub ip: u16, pub reason: String }
impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "Guest halted at {:04X}: {}", self.ip, self.reason) }
}
impl std::error::Error for Fault {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextCell { pub character:u8, pub attribute:u8 }
#[derive(Clone, Debug, PartialEq,Eq)]
pub struct GraphicsFrame { pub width:u32,pub height:u32,pub pixels:Vec<u8>,pub palette:[[u8;3];256] }

pub struct FixedGuest {
    ram: Box<[u8]>,
    regs: [u16;8], // AX,CX,DX,BX,SP,BP,SI,DI
    segs: [u16;4], // ES,CS,SS,DS
    ip:u16,
    flags:u16,
    cursor:usize,
    input:VecDeque<u8>,
    halted:bool,
    faulted:bool,
    ticks:u64,
    disk:&'static [u8],
    graphics_allowed:bool,
    mode:u8,
    palette:[[u8;3];256],
    dac_pos:usize,
    stage_loaded:bool,
    stage_started:bool,
}
impl FixedGuest {
    pub fn new() -> Result<Self,Fault> {
        Self::new_image(&TEXT_DISK,TEXT_PIN,false)
    }
    pub fn new_graphics()->Result<Self,Fault>{Self::new_image(&GRAPHICS_DISK,GRAPHICS_PIN,true)}
    fn new_image(disk:&'static [u8],pin:&str,graphics_allowed:bool)->Result<Self,Fault>{
        let actual=format!("{:x}",Sha256::digest(disk));
        if actual != pin.trim() || disk.len() != 1_474_560 || disk[510..512] != [0x55,0xaa] {
            return Err(Fault{ip:START_IP, reason:"embedded demo disk identity mismatch".into()});
        }
        let mut x=Self { ram:vec![0;MEMORY_SIZE].into_boxed_slice(), regs:[0;8],segs:[0;4], ip:START_IP, flags:0, cursor:0,input:VecDeque::new(),halted:false,faulted:false,ticks:0, disk, graphics_allowed, mode:3, palette:[[0;3];256],dac_pos:0,stage_loaded:false,stage_started:false };
        x.ram[START_IP as usize..START_IP as usize+512].copy_from_slice(&disk[..512]);
        x.clear_screen();
        Ok(x)
    }
    /// Count decoded operations plus bounded string repetitions, not CPU time.
    pub fn instructions(&self)->u64 { self.ticks }
    pub fn is_halted(&self)->bool { self.halted }
    pub fn screen(&self)->Vec<TextCell> {
        self.ram[VGA_TEXT..VGA_TEXT+VGA_BYTES].chunks_exact(2).map(|v|TextCell{character:v[0],attribute:v[1]}).collect()
    }
    pub fn graphics_frame(&self)->Option<GraphicsFrame>{
        if self.mode!=0x13{return None}
        Some(GraphicsFrame{
            width:320,height:200,pixels:self.ram[VGA_GRAPHICS..VGA_GRAPHICS+GRAPHICS_BYTES].to_vec(),palette:self.palette
        })
    }
    pub fn screen_ascii(&self)->String {
        let mut out=String::with_capacity(81*25);
        for row in self.screen().chunks_exact(80) {
            for c in row { out.push(if c.character.is_ascii_graphic() || c.character==b' ' { c.character as char } else {' '}); }
            out.push('\n');
        }
        out
    }
    /// No arbitrary string/input channel; only the fixed guest's local menu keys.
    pub fn send_key(&mut self, key:Key)->Result<(),Fault> {
        if self.halted||self.faulted {return Err(self.fault("session terminated"))}
        if self.input.len()>=8 {return Err(self.fault("keyboard queue full"))}
        self.input.push_back(key.ascii()); Ok(())
    }
    pub fn run(&mut self)->Result<State,Fault> {
        if self.faulted{return Err(self.fault("session was stopped after fault"))}
        if self.halted {return Ok(State::Halted)}
        let started=self.ticks;
        while self.ticks-started<SLICE_BUDGET {
            if self.ticks>=SESSION_BUDGET {self.faulted=true;return Err(self.fault("session operation budget"))}
            match self.step() {
                Ok(Some(s))=>return Ok(s),
                Ok(None)=>{},
                Err(e)=>{self.faulted=true;return Err(e)}
            }
        }
        self.faulted=true;Err(self.fault("instruction slice budget"))
    }
    fn fault(&self,reason:impl Into<String>)->Fault {Fault{ip:self.ip,reason:reason.into()}}
    fn charge(&mut self,n:u64)->Result<(),Fault>{
        let next=self.ticks.checked_add(n).ok_or_else(||self.fault("operation counter overflow"))?;
        if next>SESSION_BUDGET{return Err(self.fault("session operation budget"))}
        self.ticks=next;Ok(())
    }
    fn clear_screen(&mut self) { for word in self.ram[VGA_TEXT..VGA_TEXT+VGA_BYTES].chunks_exact_mut(2) {word.copy_from_slice(&[b' ',7]);}self.cursor=0; }
    fn index(reg:Register)->Option<(usize,u8)> {
        use Register::*;
        Some(match reg {AX=>(0,16),CX=>(1,16),DX=>(2,16),BX=>(3,16),SP=>(4,16),BP=>(5,16),SI=>(6,16),DI=>(7,16),AL=>(0,8),CL=>(1,8),DL=>(2,8),BL=>(3,8),AH=>(0,9),CH=>(1,9),DH=>(2,9),BH=>(3,9),_=>return Option::None})
    }
    fn seg_index(reg:Register)->Option<usize>{use Register::*;match reg{ES=>Some(0),CS=>Some(1),SS=>Some(2),DS=>Some(3),_=>Option::None}}
    fn read_reg(&self,r:Register)->Result<u32,Fault>{
        if let Some((i,b))=Self::index(r){return Ok(match b {8=>self.regs[i]&255,9=>self.regs[i]>>8,_=>self.regs[i]} as u32)}
        if let Some(i)=Self::seg_index(r){return Ok(self.segs[i] as u32)}
        if r==Register::None {return Ok(0)}
        Err(self.fault(format!("unsupported register {r:?}")))
    }
    fn write_reg(&mut self,r:Register,v:u32)->Result<(),Fault>{
        if let Some((i,b))=Self::index(r){self.regs[i]=match b {8=>(self.regs[i]&0xff00)|(v as u16&255),9=>(self.regs[i]&255)|((v as u16&255)<<8),_=>v as u16};return Ok(())}
        if let Some(i)=Self::seg_index(r){
            let allowed=match i{0=>matches!(v,0|0xa000|0xb800),1..=3=>v==0,_=>false};
            if !allowed{return Err(self.fault("unsupported demo segment mapping"))}
            self.segs[i]=v as u16;return Ok(())
        }
        Err(self.fault(format!("unsupported destination {r:?}")))
    }
    fn addr(&self,seg:u16,off:u16)->usize { ((seg as usize*16)+(off as usize)) & 0xfffff }
    fn mem_read(&self,addr:usize,bytes:usize)->Result<u32,Fault>{
        if !matches!(bytes,1|2|4)||addr.checked_add(bytes).is_none_or(|x|x>MEMORY_SIZE){return Err(self.fault("memory read out of range"))}
        let mut v=0u32;for i in 0..bytes {v|=(self.ram[addr+i]as u32)<<(8*i)}Ok(v)
    }
    fn mem_write(&mut self,addr:usize,bytes:usize,v:u32)->Result<(),Fault>{
        let end=addr.checked_add(bytes).ok_or_else(||self.fault("memory range overflow"))?;
        // Exact mapped writable regions derived from the frozen ELF symbol tables:
        // private stack, two boot bytes, selected guest's state bytes, VGA only.
        // Boot-sector/guest code, strings, font, tables and immutable fixture are never writable.
        let within=|a:usize,b:usize|addr>=a&&end<=b;
        let state=if self.graphics_allowed{
            within(0x82ad,0x82b9)||within(0x8edd,0x8edf)
        }else{within(0x8222,0x822e)};
        let allowed=within(0x7000,0x7c00)||within(0x7c9b,0x7c9d)||state
            ||within(VGA_TEXT,VGA_TEXT+VGA_BYTES)
            ||(self.mode==0x13&&within(VGA_GRAPHICS,VGA_GRAPHICS+GRAPHICS_BYTES));
        if !matches!(bytes,1|2|4)||!allowed{return Err(self.fault(format!("guest write outside demo mapping {addr:#x}")))}
        for i in 0..bytes {self.ram[addr+i]=(v>>(8*i))as u8}Ok(())
    }
    fn mem_addr(&self,i:&Instruction)->Result<usize,Fault>{
        let seg=self.read_reg(i.memory_segment())? as u16;
        let base=self.read_reg(i.memory_base())?;let index=self.read_reg(i.memory_index())?;
        let scale=i.memory_index_scale();
        if scale!=1{return Err(self.fault("unsupported address scale"))}
        let off=base.wrapping_add(index).wrapping_add(i.memory_displacement32()) as u16;
        Ok(self.addr(seg,off))
    }
    fn width(&self,i:&Instruction,op:u32)->Result<usize,Fault>{
        match i.op_kind(op) {
            OpKind::Register=>if let Some((_,b))=Self::index(i.op_register(op)){Ok(if b==16{2}else{1})}else if Self::seg_index(i.op_register(op)).is_some(){Ok(2)}else{Err(self.fault("unsupported register width"))},
            OpKind::Memory=>match i.memory_size().size(){1=>Ok(1),2=>Ok(2),4=>Ok(4),_=>Err(self.fault("unsupported memory width"))},
            _=>Err(self.fault("unsupported operand width")),
        }
    }
    fn op(&self,i:&Instruction,n:u32)->Result<u32,Fault>{
        Ok(match i.op_kind(n){
            OpKind::Register=>self.read_reg(i.op_register(n))?,
            OpKind::Memory=>self.mem_read(self.mem_addr(i)?,self.width(i,n)?)?,
            OpKind::Immediate8=>i.immediate8()as u32,
            OpKind::Immediate8to16=>i.immediate8to16()as u16 as u32,
            OpKind::Immediate16=>i.immediate16()as u32,
            OpKind::Immediate32=>i.immediate32(),
            _=>return Err(self.fault(format!("unsupported operand {:?}",i.op_kind(n))))
        })
    }
    fn set_op(&mut self,i:&Instruction,n:u32,v:u32)->Result<(),Fault>{
        match i.op_kind(n){OpKind::Register=>self.write_reg(i.op_register(n),v),OpKind::Memory=>self.mem_write(self.mem_addr(i)?,self.width(i,n)?,v),_=>Err(self.fault("unsupported destination operand"))}
    }
    fn zc(&mut self,value:u32,width:usize,carry:bool){let mask=match width{1=>255,2=>65535,_=>u32::MAX};self.flags=(self.flags&!(ZF|CF)) | if value&mask==0{ZF}else{0} | if carry{CF}else{0};}
    fn push(&mut self,v:u16)->Result<(),Fault>{
        let next=self.regs[4].checked_sub(2).ok_or_else(||self.fault("stack underflow"))?;
        if self.segs[2]!=0||!(0x7000..=0x7bfe).contains(&next){return Err(self.fault("guest stack out of range"))}
        self.regs[4]=next;self.mem_write(next as usize,2,v as u32)
    }
    fn pop(&mut self)->Result<u16,Fault>{
        let at=self.regs[4];
        if self.segs[2]!=0||!(0x7000..=0x7bfe).contains(&at){return Err(self.fault("guest stack out of range"))}
        let v=self.mem_read(at as usize,2)? as u16;self.regs[4]=at+2;Ok(v)
    }
    fn advance_string(&mut self,r:usize,bytes:usize){self.regs[r]=if self.flags&DF==0{self.regs[r].wrapping_add(bytes as u16)}else{self.regs[r].wrapping_sub(bytes as u16)}}
    fn branch(&mut self,i:&Instruction)->Result<(),Fault>{if i.op0_kind()!=OpKind::NearBranch16{return Err(self.fault("unsupported branch width"))}self.ip=i.near_branch16();Ok(())}
    fn bios(&mut self,vector:u8,start:u16)->Result<Option<State>,Fault>{
        let ax=self.regs[0];let ah=(ax>>8)as u8;
        match (vector,ah) {
            (0x13,0)=>{self.flags&=!CF;self.write_reg(Register::AH,0)?;},
            (0x13,2)=>{
                if start!=0x7c3d||ax!=0x0210||self.regs[1]!=2||self.regs[2]!=0||self.segs[0]!=0||self.regs[3]!=0x8000{return Err(self.fault("unapproved BIOS disk request"))}
                if self.stage_loaded{return Err(self.fault("repeated stage disk request"))}
                self.ram[0x8000..0xa000].copy_from_slice(&self.disk[512..512+8192]);self.stage_loaded=true;self.flags&=!CF;self.write_reg(Register::AH,0)?;
            },
            (0x10,0)=>{match ax as u8{3=>{self.mode=3;self.clear_screen();},0x13 if self.graphics_allowed=>{self.mode=0x13; self.ram[VGA_GRAPHICS..VGA_GRAPHICS+GRAPHICS_BYTES].fill(0);self.palette=[[0;3];256];self.dac_pos=0;},_=>return Err(self.fault("unsupported demo VGA mode"))}},
            (0x10,1)=>{},
            (0x10,0x0f)=>{self.regs[0]=((if self.mode==3{80}else{40})<<8)|self.mode as u16;self.write_reg(Register::BH,0)?;},
            (0x10,0x0e)=>{if self.cursor<2000 {let a=VGA_TEXT+self.cursor*2;self.ram[a]=ax as u8;self.ram[a+1]=7;self.cursor+=1}},
            (0x16,0)=>{
                if let Some(key)=self.input.pop_front(){self.regs[0]=key as u16}
                else {self.ip=start;return Ok(Some(State::WaitingForKey))}
            },
            _=>return Err(self.fault(format!("unapproved BIOS interrupt {vector:02x}/{ah:02x}")))
        }
        Ok(None)
    }
    fn virtual_out(&mut self,port:u16,value:u8)->Result<(),Fault>{
        if !self.graphics_allowed||self.mode!=0x13{return Err(self.fault("graphics DAC unavailable"))}
        match port{
            0x3c8 if value==0=>{self.dac_pos=0;Ok(())},
            0x3c9 if self.dac_pos<33&&value<64=>{let index=self.dac_pos/3;let sub=self.dac_pos%3;self.palette[index][sub]=(value<<2)|((value&1)*3);self.dac_pos+=1;Ok(())},
            _=>Err(self.fault("unapproved virtual I/O request"))
        }
    }
    fn step(&mut self)->Result<Option<State>,Fault>{
        if self.segs[1]!=0{return Err(self.fault("nonzero code segment"))}
        let start=self.ip;let at=start as usize;
        if at>=0x8000&&!self.stage_started {
            if !self.stage_loaded||at!=0x8006 {return Err(self.fault("guest entry before exact stage load"))}
            self.stage_started=true;
        }
        if self.stage_started&&at<0x8000{return Err(self.fault("unexpected return to boot sector"))}
        // Permit instruction fetch only from the original code ranges, not from
        // mutable globals, stack, boot padding or embedded display-list data.
        let ranges:&[(usize,usize)]=if self.graphics_allowed{
            &[(0x7c00,0x7c9b),(0x8006,0x829d),(0x8edf,0x90ac)]
        }else{&[(0x7c00,0x7c9b),(0x8006,0x8212)]};
        let limit=ranges.iter().find(|&&(a,b)|at>=a&&at<b).map(|x|x.1)
           .ok_or_else(||self.fault("instruction pointer outside original code ranges"))?;
        let end=(at+15).min(limit);
        let mut d=Decoder::with_ip(16,&self.ram[at..end],start as u64,DecoderOptions::NONE);
        let i=d.decode();if i.is_invalid(){return Err(self.fault("invalid instruction"))}
        self.ip=i.next_ip16();self.charge(1)?;
        use Mnemonic::*;
        match i.mnemonic(){
            Cli|Sti=>{},Cld=>self.flags&=!DF,Std=>self.flags|=DF,
            Mov=>{let v=self.op(&i,1)?;self.set_op(&i,0,v)?;},
            Xor|And|Test|Cmp|Add|Sub|Inc|Dec|Shl=>{
                let m=i.mnemonic();let w=self.width(&i,0)?;let a=self.op(&i,0)?;
                let b=if matches!(m,Inc|Dec){1}else {self.op(&i,1)?};
                let max=match w{1=>0xffu64,2=>0xffff,_=>0xffff_ffff};
                let (v,c)=match m{
                    Xor=>(a^b,false),And|Test=>(a&b,false),Cmp|Sub=>(a.wrapping_sub(b),a<b),
                    Add=>{let s=a as u64+b as u64;(s as u32,s>max)},
                    Inc=>(a.wrapping_add(1),self.flags&CF!=0),Dec=>(a.wrapping_sub(1),self.flags&CF!=0),
                    Shl=>{if b!=1{return Err(self.fault("unsupported shift"))}(a<<1,((a as u64)<<1)>max)},_=>unreachable!()
                };
                self.zc(v,w,c);
                if !matches!(m,Test|Cmp){self.set_op(&i,0,v)?;}
            },
            Pusha=>{let old=self.regs[4];for r in [self.regs[0],self.regs[1],self.regs[2],self.regs[3],old,self.regs[5],self.regs[6],self.regs[7]]{self.push(r)?}},
            Popa=>{for index in [7,6,5,4,3,2,1,0]{let v=self.pop()?;if index!=4{self.regs[index]=v;}}},
            Pushf=>self.push(self.flags|2)?,
            Popf=>{self.flags=self.pop()?& (CF|ZF|DF);},
            Mul=>{if self.width(&i,0)?!=2{return Err(self.fault("unsupported multiply"))}let b=self.op(&i,0)?;let n=(self.regs[0]as u32)*b;self.regs[0]=n as u16;self.regs[2]=(n>>16)as u16;self.flags=(self.flags&!CF)|if self.regs[2]!=0{CF}else{0};},
            Out=>{let port=self.op(&i,0)? as u16;let v=self.op(&i,1)?as u8;self.virtual_out(port,v)?;},
            Outsb=>{if !i.has_rep_prefix()||self.regs[1]>33{return Err(self.fault("unsupported DAC sequence"))}let count=self.regs[1];self.charge(count as u64)?;for _ in 0..count {let v=self.mem_read(self.addr(self.segs[3],self.regs[6]),1)?as u8;self.virtual_out(self.regs[2],v)?;self.advance_string(6,1);self.regs[1]=self.regs[1].wrapping_sub(1)}},
            Push=>{let v=self.op(&i,0)?;self.push(v as u16)?},
            Pop=>{let v=self.pop()?;self.set_op(&i,0,v as u32)?},
            Jmp=>{if i.op0_kind()==OpKind::FarBranch16{let seg=i.far_branch_selector();if seg!=0{return Err(self.fault("unsupported far jump segment"))}self.ip=i.far_branch16();}else{self.branch(&i)?}},
            Je|Jne|Ja|Jbe|Jb|Jae|Jcxz|Loop=>{
                let condition=match i.mnemonic(){Je=>self.flags&ZF!=0,Jne=>self.flags&ZF==0,Ja=>self.flags&(CF|ZF)==0,Jbe=>self.flags&(CF|ZF)!=0,Jb=>self.flags&CF!=0,Jae=>self.flags&CF==0,Jcxz=>self.regs[1]==0,Loop=>{self.regs[1]=self.regs[1].wrapping_sub(1);self.regs[1]!=0},_=>false};
                if condition{self.branch(&i)?}
            },
            Call=>{let next=self.ip;self.push(next)?;self.branch(&i)?},
            Ret=>self.ip=self.pop()?,
            Lodsb|Lodsw|Stosb|Stosw|Movsb=>{
                let m=i.mnemonic();let w=if matches!(m,Lodsw|Stosw){2}else{1};
                let rep=i.has_rep_prefix();
                let iterations=if rep{self.regs[1]as usize}else{1};
                if iterations>4096{return Err(self.fault("string instruction budget"))}
                if rep{self.charge(iterations as u64)?;}
                for _ in 0..iterations{
                    match m{
                        Lodsb|Lodsw=>{let v=self.mem_read(self.addr(self.segs[3],self.regs[6]),w)?;self.write_reg(if w==1{Register::AL}else{Register::AX},v)?;self.advance_string(6,w)},
                        Stosb|Stosw=>{let v=self.read_reg(if w==1{Register::AL}else{Register::AX})?;self.mem_write(self.addr(self.segs[0],self.regs[7]),w,v)?;self.advance_string(7,w)},
                        Movsb=>{let v=self.mem_read(self.addr(self.segs[3],self.regs[6]),1)?;self.mem_write(self.addr(self.segs[0],self.regs[7]),1,v)?;self.advance_string(6,1);self.advance_string(7,1)},
                        _=>unreachable!()
                    }
                    if rep{self.regs[1]=self.regs[1].wrapping_sub(1)}
                }
            },
            Int=>return self.bios(i.immediate8(),start),
            Hlt=>{self.halted=true;return Ok(Some(State::Halted))},
            Nop=>{},
            other=>return Err(Fault{ip:start,reason:format!("unsupported demo instruction {other:?}")})
        }
        Ok(None)
    }
}

impl Drop for FixedGuest {
    fn drop(&mut self){
        // Logical cleanup; not a guarantee about physical RAM/pagefile erasure.
        self.ram.fill(0); self.input.clear(); self.regs.fill(0);
        std::hint::black_box(&self.ram);
    }
}

#[cfg(test)]
mod guards{
    use super::*;
    #[test]
    fn wrong_image_identity_rejected_before_boot(){
        assert!(FixedGuest::new_image(&TEXT_DISK,"00",false).is_err());
    }
    #[test]
    fn disallowed_host_interfaces_refuse(){
        let mut g=FixedGuest::new().unwrap();
        assert!(g.mem_write(0x20000,1,0).is_err());
        assert!(g.mem_write(0x7c00,1,0).is_err());
        assert!(g.mem_write(0x8006,1,0).is_err());
        assert!(g.mem_write(0x8212,1,0).is_err()); // fixed fixture
        assert!(g.mem_write(0x8222,1,0).is_ok()); // precisely the demo state
        assert!(g.mem_write(0x8221,2,0).is_err()); // straddling state/code/data
        assert!(g.mem_write(VGA_GRAPHICS,1,0).is_err());
        assert!(g.virtual_out(0x3c8,0).is_err());
        assert!(g.bios(0x21,g.ip).is_err()); // no DOS, process or filesystem.
        g.regs[0]=0x0301;assert!(g.bios(0x13,g.ip).is_err()); // no disk writes.
        g.regs[4]=0x8224;assert!(g.push(1).is_err());assert!(g.pop().is_err());
    }
    #[test]
    fn only_fixed_menu_keys_and_bounded_queue(){
        let mut g=FixedGuest::new().unwrap();
        for _ in 0..8{g.send_key(Key::Home).unwrap();}
        assert!(g.send_key(Key::Quit).is_err());
    }
    #[test]
    fn budget_and_unmapped_fetch_fail_closed(){
        let mut g=FixedGuest::new().unwrap();
        g.ticks=SESSION_BUDGET;assert!(g.run().is_err());assert!(g.send_key(Key::Home).is_err());
        let mut g=FixedGuest::new().unwrap();g.ip=0x1234;
        assert!(g.run().is_err());assert!(g.send_key(Key::Home).is_err());
        let mut g=FixedGuest::new().unwrap();g.ip=0x8006;
        assert!(g.run().is_err());assert!(g.send_key(Key::Home).is_err());
    }
}
