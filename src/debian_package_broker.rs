//! Source-only clean Debian package provisioning policy for the pinned FRACTURE
//! Desktop. This module opens NO socket, starts NO process, downloads NO URL,
//! launches NO guest, and does not alter the existing no-NIC/generic-text
//! ingress implementation. It verifies one reviewed immutable package and
//! builds a fixed read-only media payload. A future restricted guest broker's
//! *protocol* is implemented but its production activation is fail-closed.
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub const SOURCE_HOST: &str = "deb.debian.org";
pub const SOURCE_PATH: &str = "/debian/pool/main/h/hello/hello_2.10-5_amd64.deb";
pub const PACKAGE_FILENAME: &str = "hello_2.10-5_amd64.deb";
pub const PACKAGE_NAME: &str = "hello";
pub const PACKAGE_VERSION: &str = "2.10-5";
pub const PACKAGE_ARCH: &str = "amd64";
pub const PACKAGE_SIZE: usize = 53_228;
/// Independently reviewed official Debian package download page:
/// https://packages.debian.org/trixie/amd64/hello/download
/// Live signed Release/Packages chain is a separate provenance QA gate.
pub const PACKAGE_SHA256: &str =
    "4536aabbb75ec21ffe161099ee4b97274945770bdb0682e25ec322421211ca5e";
pub const PACKAGE_MEDIA_FILENAME: &str = "fracture-debian-package.iso";
pub const PACKAGE_VOLUME_LABEL: &str = "FRACTURE_DEBIAN_PKG";
pub const BROKER_GUEST_HOST: &str = "10.0.2.100:8080";
pub const BROKER_PATH: &str = "/fracture/v1/hello_2.10-5_amd64.deb";
pub const BROKER_USER_AGENT: &str = "FRACTURE-Package-Smoke/1";
pub const HEADER_LIMIT: usize = 4_096;
pub const MAX_ATTEMPTS: u8 = 8;
pub const SESSION_TTL_SECS: u64 = 120;
pub const MEDIA_LIMIT: usize = 256 * 1024;

/// No boolean supplied by a UI, user or remote guest can enable a NIC. A later
/// independent, explicitly reviewed exact native transport implementation has
/// to replace this unconditional gate after Windows isolation acceptance.
pub const fn native_package_network_ready() -> bool { false }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Profile { #[default] Unknown, PinnedDebianDesktop }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub profile: Profile,
    pub runtime_hashes_verified: bool,
    pub image_hash_verified: bool,
    pub stopped_before_fresh_boot: bool,
    pub disposable_clean_session: bool,
    pub no_host_shares: bool,
    pub no_existing_nic: bool,
    pub no_prior_generic_ingress: bool,
    pub no_unknown_samples: bool,
    /// Actual official archive signing-key / Release / Packages / package
    /// digest chain verified by a trusted host-side verifier. The public
    /// package page hash alone cannot set this field. This is not a
    /// separate cryptographic signature on the .deb itself.
    pub official_repository_chain_verified: bool,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Consent { #[default] NotGranted, SeparateExplicitPackageApproval }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode { #[default] Offline, TrustedPackageMedia }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    ConsentRequired, WrongGuest, RuntimeOrMediaUnverified, NotFreshOrStopped,
    SharingOrNicPresent, PriorIngressOrUnknownFile, ProvenanceNotReviewed,
    PackageSessionAlreadyReserved, NativeTransportUnverified,
}

/// Owned by worker state, not merely a visible button. Once a trusted package
/// session is reserved, neither generic user ingress nor a network toggle can
/// run. A failure still requires a fresh clean session, not an unsafe reset.
#[derive(Debug, Default)]
pub struct SessionGate {
    mode: Mode,
    generic_ingress_used: bool,
    unknown_activity_observed: bool,
}
/// One-shot permission for fixed verified package media. No Clone, Serialize
/// or public constructor. Consume when building the medium.
pub struct MediaPermit { _private: () }
/// No production constructor is reachable in this revision.
pub struct NetworkPermit { _private: () }

impl SessionGate {
    pub fn mode(&self) -> Mode { self.mode }
    pub fn generic_ingress_allowed(&self) -> bool {
        self.mode == Mode::Offline && !self.generic_ingress_used && !self.unknown_activity_observed
    }
    /// Call before accepting or preparing *any* ordinary ingress. This records
    /// the session even if preparation later fails; do not clear it on error.
    pub fn reserve_generic_ingress(&mut self) -> Result<(), Block> {
        if !self.generic_ingress_allowed() { return Err(Block::PriorIngressOrUnknownFile); }
        self.generic_ingress_used = true;
        Ok(())
    }
    /// Unknown-file execution is never authorized by this module. If the host
    /// detects unexpected import or activity, permanently taint this session.
    pub fn observe_unknown_activity(&mut self) { self.unknown_activity_observed = true; }
    pub const fn unknown_sample_execution_allowed(&self) -> bool { false }

    fn preflight(&self, f: Facts, consent: Consent) -> Result<(), Block> {
        if consent != Consent::SeparateExplicitPackageApproval { return Err(Block::ConsentRequired); }
        if self.mode != Mode::Offline { return Err(Block::PackageSessionAlreadyReserved); }
        if f.profile != Profile::PinnedDebianDesktop { return Err(Block::WrongGuest); }
        if !f.runtime_hashes_verified || !f.image_hash_verified { return Err(Block::RuntimeOrMediaUnverified); }
        if !f.stopped_before_fresh_boot || !f.disposable_clean_session { return Err(Block::NotFreshOrStopped); }
        if !f.no_host_shares || !f.no_existing_nic { return Err(Block::SharingOrNicPresent); }
        if !f.no_prior_generic_ingress || !f.no_unknown_samples ||
           self.generic_ingress_used || self.unknown_activity_observed {
            return Err(Block::PriorIngressOrUnknownFile);
        }
        if !f.official_repository_chain_verified { return Err(Block::ProvenanceNotReviewed); }
        Ok(())
    }
    pub fn reserve_trusted_media(&mut self, f: Facts, consent: Consent) -> Result<MediaPermit, Block> {
        self.preflight(f, consent)?;
        self.mode = Mode::TrustedPackageMedia;
        Ok(MediaPermit { _private: () })
    }
    /// A request for Internet must not silently switch to offline media. The
    /// user can separately select the explicitly labelled offline package path.
    pub fn reserve_live_network(&mut self, f: Facts, consent: Consent) -> Result<NetworkPermit, Block> {
        self.preflight(f, consent)?;
        Err(Block::NativeTransportUnverified)
    }
}

/// Origin selection for a future host-side fetch implementation. It receives
/// addresses from one DNS A-record lookup, not a guest-supplied URL. The caller
/// must connect to the returned *numeric* IPv4, verify TLS name SOURCE_HOST,
/// peer address+port and certificate chain, and forbid redirects/proxies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginPin { ip: Ipv4Addr }
pub fn public_package_ipv4(a: Ipv4Addr) -> bool {
    let [x,y,z,_] = a.octets();
    if x == 0 || x == 10 || x == 127 || x >= 224 { return false; }
    if x == 100 && (64..=127).contains(&y) { return false; }
    if x == 169 && y == 254 || x == 172 && (16..=31).contains(&y) { return false; }
    if x == 192 && (
        (y == 0 && (z == 0 || z == 2)) || (y == 31 && z == 196) ||
        (y == 52 && z == 193) || (y == 88 && z == 99) ||
        y == 168 || (y == 175 && z == 48)
    ) { return false; }
    if x == 198 && (y == 18 || y == 19 || (y == 51 && z == 100)) { return false; }
    if x == 203 && y == 0 && z == 113 { return false; }
    true
}
impl OriginPin {
    /// Reject the whole result if any address is private, ambiguous, IPv6
    /// or otherwise out of policy. The A-only resolver should not return v6.
    pub fn from_resolved_answers(answers: &[IpAddr]) -> io::Result<Self> {
        if answers.is_empty() || answers.len() > 8 { return Err(bad("Official origin answer count")); }
        let mut selected: Option<Ipv4Addr> = None;
        for v in answers {
            let IpAddr::V4(a) = *v else { return Err(bad("IPv6 not allowed")); };
            if !public_package_ipv4(a) { return Err(bad("Non-public IPv4 in official answer")); }
            if selected.is_none_or(|s| a < s) { selected = Some(a); }
        }
        Ok(Self { ip: selected.ok_or_else(|| bad("Missing origin IPv4"))? })
    }
    pub const fn ip(self) -> Ipv4Addr { self.ip }
    pub const fn tls_name(self) -> &'static str { SOURCE_HOST }
    pub const fn port(self) -> u16 { 443 }
    pub fn peer_matches(self, observed: SocketAddr) -> bool {
        observed == SocketAddr::from((self.ip, 443))
    }
}

/// Only the one exact immutable official package is allowed, independently of
/// a later transport. Reject a redirect, encoded/partial body, or wrong length
/// before consuming bytes. A TLS identity/peer failure remains an adapter gate.
pub fn exact_package_response(status: u16, content_length: Option<u64>, encoding: Option<&str>,
                              has_redirect: bool, transfer_encoding_present: bool) -> bool {
    status == 200 && content_length == Some(PACKAGE_SIZE as u64) &&
    matches!(encoding, None | Some("identity")) && !has_redirect && !transfer_encoding_present
}

fn bad(s: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, s) }
fn sha_hex(b: &[u8]) -> String { format!("{:x}", Sha256::digest(b)) }
fn exact_bytes(mut r: impl Read, size: usize, expected_sha: &str) -> io::Result<Box<[u8]>> {
    if size == 0 || size > PACKAGE_SIZE || expected_sha.len() != 64 {
        return Err(bad("Package bounds"));
    }
    let mut bytes = Vec::with_capacity(size);
    r.by_ref().take(size as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() != size || sha_hex(&bytes) != expected_sha { return Err(bad("Package size/SHA-256 mismatch")); }
    Ok(bytes.into_boxed_slice())
}

/// No generic pin constructor or host path selector. Immutable bytes only.
pub struct VerifiedHello { bytes: Box<[u8]> }
impl VerifiedHello {
    pub fn from_official_reader(r: impl Read) -> io::Result<Self> {
        let bytes = exact_bytes(r, PACKAGE_SIZE, PACKAGE_SHA256)?;
        if !bytes.starts_with(b"!<arch>\n") { return Err(bad("Invalid reviewed Debian archive marker")); }
        Ok(Self { bytes })
    }
    pub fn bytes(&self) -> &[u8] { &self.bytes }
}

/// Read-only medium image, not an installed package and not a network channel.
/// Backend creates only the fixed owned temporary file, never a guest-selected
/// host path, holds verification lock and QMP-confirmed ro role, and removes
/// only the exact owned medium after process exit.
pub struct TrustedPackageMedium { bytes: Vec<u8> }
impl TrustedPackageMedium {
    pub fn bytes(&self) -> &[u8] { &self.bytes }
    pub fn sha256(&self) -> String { sha_hex(&self.bytes) }
}
const SECTOR: usize=2048;
const ROOT_SECTOR: usize=20;
fn both16(t: &mut [u8], x: u16) { t[..2].copy_from_slice(&x.to_le_bytes());t[2..4].copy_from_slice(&x.to_be_bytes()); }
fn both32(t: &mut [u8], x: u32) { t[..4].copy_from_slice(&x.to_le_bytes());t[4..8].copy_from_slice(&x.to_be_bytes()); }
fn record(block:u32,len:u32,dir:bool,name:&[u8])->Vec<u8>{
    let n=33+name.len()+usize::from(name.len()%2==0);let mut v=vec![0;n];
    v[0]=n as u8;both32(&mut v[2..10],block);both32(&mut v[10..18],len);
    v[18..25].copy_from_slice(&[127,1,1,0,0,0,0]);v[25]=if dir{2}else{0};
    both16(&mut v[28..32],1);v[32]=name.len()as u8;v[33..33+name.len()].copy_from_slice(name);v
}
fn fixed_iso(payload:&[u8],checksum:&str)->io::Result<TrustedPackageMedium>{
    // Fixed names ONLY; no generic entry builder/executable filename selector.
    let checksum=format!("{checksum}  HELLO.DEB\n");
    let readme=b"FRACTURE: OFFLINE TRUSTED DEBIAN PACKAGE\n\nFixed GNU hello package for the clean Debian guest only.\nNo autorun. No host installation. Verify SHA256 before installing.\nThe ordinary user file import remains unavailable for this session.\n";
    let entries:[(&[u8],&[u8]);3]=[(b"HELLO.DEB;1",payload),(b"README.TXT;1",readme),(b"SHA256.TXT;1",checksum.as_bytes())];
    if payload.is_empty()||payload.len()>PACKAGE_SIZE {return Err(bad("Reviewed media package bounds"));}
    let content_blocks=ROOT_SECTOR+1+entries.iter().map(|(_,b)|b.len().div_ceil(SECTOR)).sum::<usize>();
    let blocks=content_blocks.max(32);
    let size=blocks.checked_mul(SECTOR).filter(|n|*n<=MEDIA_LIMIT).ok_or_else(||bad("Media exceeds bound"))?;
    let mut out=vec![0;size];
    // ISO 9660 only. System area zero, no El Torito/boot/autorun descriptor.
    let p=&mut out[16*SECTOR..17*SECTOR];p[0]=1;p[1..6].copy_from_slice(b"CD001");p[6]=1;
    p[8..72].fill(b' ');p[8..16].copy_from_slice(b"FRACTURE");
    p[40..40+PACKAGE_VOLUME_LABEL.len()].copy_from_slice(PACKAGE_VOLUME_LABEL.as_bytes());
    both32(&mut p[80..88],blocks as u32);both16(&mut p[120..124],1);both16(&mut p[124..128],1);
    both16(&mut p[128..132],SECTOR as u16);both32(&mut p[132..140],10);
    p[140..144].copy_from_slice(&18u32.to_le_bytes());p[148..152].copy_from_slice(&19u32.to_be_bytes());
    p[156..190].copy_from_slice(&record(ROOT_SECTOR as u32,SECTOR as u32,true,&[0]));
    p[190..813].fill(b' ');for at in [813,830,847,864]{p[at..at+16].copy_from_slice(b"2027010100000000");}p[881]=1;
    let t=&mut out[17*SECTOR..18*SECTOR];t[0]=255;t[1..6].copy_from_slice(b"CD001");t[6]=1;
    let le=&mut out[18*SECTOR..18*SECTOR+10];le[0]=1;le[2..6].copy_from_slice(&(ROOT_SECTOR as u32).to_le_bytes());le[6..8].copy_from_slice(&1u16.to_le_bytes());
    let be=&mut out[19*SECTOR..19*SECTOR+10];be[0]=1;be[2..6].copy_from_slice(&(ROOT_SECTOR as u32).to_be_bytes());be[6..8].copy_from_slice(&1u16.to_be_bytes());
    let mut root=record(ROOT_SECTOR as u32,SECTOR as u32,true,&[0]);root.extend(record(ROOT_SECTOR as u32,SECTOR as u32,true,&[1]));
    let mut sector=ROOT_SECTOR+1;
    for (name,data) in entries {
        root.extend(record(sector as u32,data.len()as u32,false,name));
        out[sector*SECTOR..sector*SECTOR+data.len()].copy_from_slice(data);
        sector+=data.len().div_ceil(SECTOR);
    }
    if root.len()>SECTOR||sector!=content_blocks{return Err(bad("Fixed ISO bounds"));}
    out[ROOT_SECTOR*SECTOR..ROOT_SECTOR*SECTOR+root.len()].copy_from_slice(&root);
    Ok(TrustedPackageMedium{bytes:out})
}
pub fn build_trusted_package_media(_permit:MediaPermit, package:VerifiedHello)->io::Result<TrustedPackageMedium>{
    // Reverify the exact reviewed pin immediately before building. The public
    // path cannot supply the test-only bytes used by the synthetic QA fixtures.
    if package.bytes.len()!=PACKAGE_SIZE || sha_hex(&package.bytes)!=PACKAGE_SHA256 {
        return Err(bad("Reviewed package recheck failed"));
    }
    fixed_iso(&package.bytes, PACKAGE_SHA256)
}

/// The future guest-facing service serves only pre-fetched immutable bytes.
/// No DNS/URL/host/port from request data, upstream relay, CONNECT, forwarding
/// request body, redirect, filesystem lookup, uploads or request logging.
/// No sockets are opened here. The caller must own a separately verified
/// constrained transport with fixed guest endpoint, finite I/O timeouts and
/// a session-only CSPRNG secret, never persisted/logged or shared with host apps.
pub struct BrokerSecret { hex:[u8;64] }
impl BrokerSecret {
    /// The adapter must obtain these bytes from the OS CSPRNG (not user text,
    /// clock, deterministic PRNG or the guest). Reject the accidental zero key.
    pub fn from_os_csprng_bytes(raw:[u8;32])->io::Result<Self>{
        if raw.iter().all(|b|*b==0) {return Err(bad("Empty session secret"));}
        let mut hex=[0;64];let chars=b"0123456789abcdef";
        for (i,b) in raw.into_iter().enumerate(){hex[i*2]=chars[(b>>4)as usize];hex[i*2+1]=chars[(b&15)as usize];}
        Ok(Self{hex})
    }
    /// For the explicitly authorized clean guest's one-shot request only.
    /// Never put this in logs, arguments on the host, or persistent settings.
    pub fn as_guest_token(&self)->&str{std::str::from_utf8(&self.hex).expect("ASCII by construction")}
    fn matches(&self,p:&str)->bool{
        let b=p.as_bytes();if b.len()!=64{return false}
        let mut delta=0u8;for(i,x)in b.iter().enumerate(){delta|=*x^self.hex[i]}delta==0
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum BrokerResult { Delivered, Denied, Expired, Exhausted, Closed }
pub struct BrokerReply<'a> { pub result:BrokerResult, body:&'a [u8] }
impl BrokerReply<'_> {
    pub fn body(&self)->&[u8]{self.body}
    pub fn write_http(&self, mut w:impl Write)->io::Result<()> {
        if self.result==BrokerResult::Delivered{
            // Known finite length, no reflect/headers supplied by client.
            write!(w,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/vnd.debian.binary-package\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",self.body.len())?;
            w.write_all(self.body)
        }else{
            w.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n")
        }
    }
}
fn accepted_request(raw:&[u8],secret:&BrokerSecret)->bool{
    if raw.len()<4||raw.len()>HEADER_LIMIT||!raw.ends_with(b"\r\n\r\n") ||
       raw.iter().any(|b|!(32..=126).contains(b)&&!matches!(*b,b'\r'|b'\n')){return false;}
    let Ok(s)=std::str::from_utf8(raw)else{return false};let s=&s[..s.len()-4];
    let mut lines=s.split("\r\n");
    let Some(line)=lines.next()else{return false};
    // Exact origin-form route; no arbitrary host, absolute URI, percent decode,
    // query, fragment, method, traversal, scheme, or request-line variants.
    let mut words=line.split(' ');
    if words.next()!=Some("GET")||words.next()!=Some(BROKER_PATH)||words.next()!=Some("HTTP/1.1")||words.next().is_some(){return false;}
    let(mut host,mut auth,mut agent,mut accept,mut close)=(false,false,false,false,false);
    for line in lines{
        let Some((key,value))=line.split_once(": ")else{return false};
        if key.eq_ignore_ascii_case("Host"){
            if host||value!=BROKER_GUEST_HOST{return false}host=true;
        }else if key.eq_ignore_ascii_case("Authorization"){
            if auth||!value.strip_prefix("Bearer ").is_some_and(|t|secret.matches(t)){return false}auth=true;
        }else if key.eq_ignore_ascii_case("User-Agent"){
            if agent||value!=BROKER_USER_AGENT{return false}agent=true;
        }else if key.eq_ignore_ascii_case("Accept"){
            if accept||value!="*/*"{return false}accept=true;
        }else if key.eq_ignore_ascii_case("Connection"){
            if close||!value.eq_ignore_ascii_case("close"){return false}close=true;
        }else{return false} // body/range/upload/TE/upgrade/cookie/proxy/referrer/other
    }
    host&&auth
}

/// Single request/response protocol state. No Clone; one valid download
/// consumes the capability *before* returning bytes, even if I/O fails.
pub struct ArtifactBroker {
    secret:BrokerSecret, bytes:Box<[u8]>, opened:u64, last:u64,
    attempts:u8, closed:bool,
}
impl ArtifactBroker {
    /// Production caller cannot obtain NetworkPermit in this revision.
    pub fn new(_permit:NetworkPermit, package:VerifiedHello, secret:BrokerSecret, monotonic_open_secs:u64)->Self{
        Self{secret,bytes:package.bytes,opened:monotonic_open_secs,last:monotonic_open_secs,attempts:0,closed:false}
    }
    pub fn shutdown(&mut self){self.closed=true;}
    pub fn respond(&mut self,request:&[u8],now:u64)->BrokerReply<'_>{
        let result=if self.closed{BrokerResult::Closed}
        else if now<self.last||now<self.opened||now-self.opened>=SESSION_TTL_SECS{
            self.closed=true;BrokerResult::Expired
        }else if self.attempts>=MAX_ATTEMPTS{
            self.closed=true;BrokerResult::Exhausted
        }else{
            self.last=now;self.attempts+=1;
            if accepted_request(request,&self.secret){self.closed=true;BrokerResult::Delivered}
            else{BrokerResult::Denied}
        };
        BrokerReply{result,body:if result==BrokerResult::Delivered{&self.bytes}else{&[]}}
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn facts()->Facts{Facts{profile:Profile::PinnedDebianDesktop,runtime_hashes_verified:true,image_hash_verified:true,stopped_before_fresh_boot:true,disposable_clean_session:true,no_host_shares:true,no_existing_nic:true,no_prior_generic_ingress:true,no_unknown_samples:true,official_repository_chain_verified:true}}
    const YES:Consent=Consent::SeparateExplicitPackageApproval;
    fn fake()->VerifiedHello{let b=b"Harmless synthetic package bytes; not a .deb";VerifiedHello{bytes:exact_bytes(b.as_slice(),b.len(),&sha_hex(b)).unwrap()}}
    fn secret()->BrokerSecret{BrokerSecret::from_os_csprng_bytes([0xAB;32]).unwrap()} // TEST fixture only
    fn broker(opened:u64)->ArtifactBroker{ArtifactBroker::new(NetworkPermit{_private:()},fake(),secret(),opened)}
    fn good(t:&str)->Vec<u8>{format!("GET {BROKER_PATH} HTTP/1.1\r\nHost: {BROKER_GUEST_HOST}\r\nAuthorization: Bearer {t}\r\nUser-Agent: {BROKER_USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n").into_bytes()}
    fn read_files(iso:&[u8])->Vec<(String,Vec<u8>)>{
        let mut v=vec![];let mut at=ROOT_SECTOR*SECTOR;let end=at+SECTOR;
        while at<end&&iso[at]!=0{
            let n=iso[at]as usize;assert!(n>=34&&at+n<=end);
            let r=&iso[at..at+n];let block=u32::from_le_bytes(r[2..6].try_into().unwrap())as usize;
            assert_eq!(block as u32,u32::from_be_bytes(r[6..10].try_into().unwrap()));
            let size=u32::from_le_bytes(r[10..14].try_into().unwrap())as usize;
            assert_eq!(size as u32,u32::from_be_bytes(r[14..18].try_into().unwrap()));
            let name=&r[33..33+r[32]as usize];
            if r[25]&2==0{assert!(block*SECTOR+size<=iso.len());v.push((std::str::from_utf8(name).unwrap().to_owned(),iso[block*SECTOR..block*SECTOR+size].to_vec()));}
            at+=n;
        }v
    }
    #[test] fn default_off_and_network_statically_blocked(){
        let mut g=SessionGate::default();assert_eq!(g.mode(),Mode::Offline);assert!(!native_package_network_ready());
        assert_eq!(g.reserve_live_network(facts(),Consent::NotGranted).err(),Some(Block::ConsentRequired));
        assert_eq!(g.reserve_live_network(facts(),YES).err(),Some(Block::NativeTransportUnverified));
        assert_eq!(g.mode(),Mode::Offline);assert!(!g.unknown_sample_execution_allowed());
    }
    #[test] fn all_missing_facts_denied(){
        let base=facts();
        let cases=[
            Facts{profile:Profile::Unknown,..base},Facts{runtime_hashes_verified:false,..base},
            Facts{image_hash_verified:false,..base},Facts{stopped_before_fresh_boot:false,..base},
            Facts{disposable_clean_session:false,..base},Facts{no_host_shares:false,..base},
            Facts{no_existing_nic:false,..base},Facts{no_prior_generic_ingress:false,..base},
            Facts{no_unknown_samples:false,..base},Facts{official_repository_chain_verified:false,..base}
        ];
        for f in cases {assert!(SessionGate::default().reserve_trusted_media(f,YES).is_err());assert!(SessionGate::default().reserve_live_network(f,YES).is_err());}
    }
    #[test] fn media_and_generic_ingress_exclusive_even_after_failed_prepare(){
        let mut g=SessionGate::default();g.reserve_generic_ingress().unwrap();assert!(g.reserve_generic_ingress().is_err());
        assert_eq!(g.reserve_trusted_media(facts(),YES).err(),Some(Block::PriorIngressOrUnknownFile));
        let mut g=SessionGate::default();let _permit=g.reserve_trusted_media(facts(),YES).unwrap();
        assert_eq!(g.mode(),Mode::TrustedPackageMedia);assert!(!g.generic_ingress_allowed());assert!(g.reserve_generic_ingress().is_err());
        assert!(g.reserve_trusted_media(facts(),YES).is_err());assert!(g.reserve_live_network(facts(),YES).is_err());
        let mut g=SessionGate::default();g.observe_unknown_activity();assert!(g.reserve_trusted_media(facts(),YES).is_err());assert!(!g.generic_ingress_allowed());
    }
    #[test] fn ipv4_special_networks_and_mixed_answers_denied(){
        for s in ["0.1.2.3","10.0.0.1","100.64.0.1","100.127.255.255","127.0.0.1","169.254.169.254","172.16.0.1","172.31.255.255","192.0.0.9","192.0.2.1","192.31.196.1","192.52.193.1","192.88.99.1","192.168.1.1","192.175.48.1","198.18.0.1","198.19.255.255","198.51.100.1","203.0.113.1","224.0.0.1","240.0.0.1","255.255.255.255"]{
            let v:IpAddr=s.parse().unwrap();assert!(OriginPin::from_resolved_answers(&[v]).is_err(),"{s}");
            assert!(OriginPin::from_resolved_answers(&["146.75.42.132".parse().unwrap(),v]).is_err(),"{s}");
        }
        for s in ["::1","::ffff:127.0.0.1","fe80::1","2606:4700:4700::1111"]{assert!(OriginPin::from_resolved_answers(&[s.parse().unwrap()]).is_err());}
        assert!(OriginPin::from_resolved_answers(&[]).is_err());
        assert!(OriginPin::from_resolved_answers(&["146.75.42.132".parse().unwrap();9]).is_err());
    }
    #[test] fn origin_numeric_peer_pinned_no_rebinding_or_port_change(){
        let p=OriginPin::from_resolved_answers(&["146.75.42.132".parse().unwrap(),"146.75.10.132".parse().unwrap()]).unwrap();
        assert_eq!(p.ip(),"146.75.10.132".parse::<Ipv4Addr>().unwrap());assert_eq!(p.tls_name(),SOURCE_HOST);assert_eq!(p.port(),443);
        assert!(p.peer_matches("146.75.10.132:443".parse().unwrap()));
        for x in ["146.75.42.132:443","146.75.10.132:80","127.0.0.1:443","[::ffff:146.75.10.132]:443"]{assert!(!p.peer_matches(x.parse().unwrap()));}
    }
    #[test] fn response_only_exact_complete_identity(){
        assert!(exact_package_response(200,Some(PACKAGE_SIZE as u64),None,false,false));
        assert!(exact_package_response(200,Some(PACKAGE_SIZE as u64),Some("identity"),false,false));
        for status in [100,206,301,302,307,308,403,500]{assert!(!exact_package_response(status,Some(PACKAGE_SIZE as u64),None,false,false))}
        for n in [None,Some(0),Some(53227),Some(53229)]{assert!(!exact_package_response(200,n,None,false,false))}
        assert!(!exact_package_response(200,Some(53228),Some("gzip"),false,false));assert!(!exact_package_response(200,Some(53228),None,true,false));assert!(!exact_package_response(200,Some(53228),None,false,true));
    }
    #[test] fn exact_reader_tamper_truncation_oversize_wrong_pin(){
        let b=b"Harmless fixed synthetic bytes";let h=sha_hex(b);
        assert_eq!(&*exact_bytes(b.as_slice(),b.len(),&h).unwrap(),b);
        assert!(exact_bytes(b.as_slice(),b.len()-1,&h).is_err());assert!(exact_bytes(&b[..b.len()-1],b.len(),&h).is_err());
        let mut changed=b.to_vec();changed[0]^=1;assert!(exact_bytes(changed.as_slice(),b.len(),&h).is_err());
        assert!(VerifiedHello::from_official_reader(vec![0u8;PACKAGE_SIZE].as_slice()).is_err());
        let mut g=SessionGate::default();let permit=g.reserve_trusted_media(facts(),YES).unwrap();assert!(build_trusted_package_media(permit,fake()).is_err());
    }
    #[test] fn deterministic_fixed_iso_synthetic_only_no_boot_or_arbitrary_names(){
        let p=fake();let h=sha_hex(p.bytes());let a=fixed_iso(p.bytes(),&h).unwrap();let b=fixed_iso(p.bytes(),&h).unwrap();
        assert_eq!(a.bytes(),b.bytes());assert_eq!(a.sha256(),b.sha256());assert!(a.bytes().len()<=MEDIA_LIMIT);
        assert!(a.bytes()[..16*SECTOR].iter().all(|x|*x==0));assert_eq!(&a.bytes()[16*SECTOR..16*SECTOR+7],b"\x01CD001\x01");
        assert_eq!(&a.bytes()[17*SECTOR..17*SECTOR+7],b"\xFFCD001\x01");
        assert_eq!(&a.bytes()[16*SECTOR+40..16*SECTOR+40+PACKAGE_VOLUME_LABEL.len()],PACKAGE_VOLUME_LABEL.as_bytes());
        let f=read_files(a.bytes());assert_eq!(f.len(),3);assert_eq!(f[0].0,"HELLO.DEB;1");assert_eq!(f[0].1,p.bytes());assert_eq!(f[1].0,"README.TXT;1");assert_eq!(f[2].0,"SHA256.TXT;1");assert_eq!(f[2].1,format!("{h}  HELLO.DEB\n").as_bytes());
        assert!(!a.bytes().windows(11).any(|w|w==b"AUTORUN.INF"));
    }
    #[test] fn exact_broker_success_binary_response_once_no_echo(){
        let mut g=broker(10);let request=good(secret().as_guest_token());let r=g.respond(&request,11);
        assert_eq!(r.result,BrokerResult::Delivered);assert_eq!(r.body(),fake().bytes());let mut out=vec![];r.write_http(&mut out).unwrap();
        let end=out.windows(4).position(|w|w==b"\r\n\r\n").unwrap()+4;assert_eq!(&out[end..],fake().bytes());
        assert!(std::str::from_utf8(&out[..end]).unwrap().starts_with("HTTP/1.1 200 OK\r\n"));assert!(!out.windows(64).any(|w|w==secret().as_guest_token().as_bytes()));
        assert_eq!(g.respond(&request,12).result,BrokerResult::Closed);
    }
    #[test] fn hostile_http_methods_targets_headers_and_smuggling_denied(){
        let t=secret();let base=String::from_utf8(good(t.as_guest_token())).unwrap();
        let attacks=[
            base.replace("GET ","CONNECT "),base.replace("GET ","POST "),base.replace("GET ","PUT "),base.replace("GET ","HEAD "),
            base.replace(BROKER_PATH,"http://deb.debian.org/debian/pool/main/h/hello/hello_2.10-5_amd64.deb"),
            base.replace(BROKER_PATH,"http://127.0.0.1/"),base.replace(BROKER_PATH,"/../../etc/passwd"),
            base.replace(BROKER_PATH,"/fracture/v1/hello_2.10-5_amd64.deb?upload=x"),
            base.replace(BROKER_PATH,"/fracture/v1/%68ello_2.10-5_amd64.deb"),
            base.replace(BROKER_GUEST_HOST,"127.0.0.1:8080"),
            base.replace(BROKER_GUEST_HOST,"[::1]:8080"),
            base.replace(BROKER_GUEST_HOST,"169.254.169.254"),
            base.replace("Connection: close\r\n","Connection: Upgrade\r\nUpgrade: websocket\r\n"),
            base.replace("Connection: close\r\n","Connection: close\r\nContent-Length: 0\r\n"),
            base.replace("Connection: close\r\n","Connection: close\r\nTransfer-Encoding: chunked\r\n"),
            base.replace("Connection: close\r\n","Connection: close\r\nRange: bytes=0-100\r\n"),
            base.replace("Connection: close\r\n","Connection: close\r\nCookie: host-secret\r\n"),
            base.replace("Connection: close\r\n","Connection: close\r\nProxy-Authorization: Basic abc\r\n"),
            base.replace("Connection: close\r\n","Connection: close\r\nhost: 10.0.2.100:8080\r\n"),
            base.replace("Connection: close\r\n",&format!("Connection: close\r\nauthorization: Bearer {}\r\n",t.as_guest_token())),
            base.replace("Authorization: Bearer","Authorization: Basic"),
            base.replace(t.as_guest_token(),&"0".repeat(64)),base.replace(t.as_guest_token(),&"a".repeat(63)),
            base.replace("\r\n","\n"),format!("{base}body"),format!("{base}{base}"),
            base.replace(BROKER_USER_AGENT,"Guest-supplied data"),
            base.replace("HTTP/1.1","HTTP/2"),base.replace("GET ","GET  "),
        ];
        for a in attacks{let mut g=broker(0);let r=g.respond(a.as_bytes(),0);assert_eq!(r.result,BrokerResult::Denied,"{a:?}");assert!(r.body().is_empty());let mut out=vec![];r.write_http(&mut out).unwrap();assert_eq!(out,b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n");}
        let mut g=broker(0);assert_eq!(g.respond(&vec![b'A';HEADER_LIMIT+1],0).result,BrokerResult::Denied);
        let mut raw=good(t.as_guest_token());raw[0]=0;assert_eq!(g.respond(&raw,0).result,BrokerResult::Denied);
    }
    #[test] fn broker_timeout_attempt_budget_shutdown_nonmonotonic_zero_secret(){
        assert!(BrokerSecret::from_os_csprng_bytes([0;32]).is_err());let req=good(secret().as_guest_token());
        let mut g=broker(50);assert_eq!(g.respond(&req,170).result,BrokerResult::Expired);assert_eq!(g.respond(&req,171).result,BrokerResult::Closed);
        let mut g=broker(50);assert_eq!(g.respond(b"invalid",51).result,BrokerResult::Denied);assert_eq!(g.respond(&req,50).result,BrokerResult::Expired);
        let mut g=broker(0);for _ in 0..MAX_ATTEMPTS{assert_eq!(g.respond(b"invalid",0).result,BrokerResult::Denied)}assert_eq!(g.respond(&req,1).result,BrokerResult::Exhausted);
        let mut g=broker(0);g.shutdown();assert_eq!(g.respond(&req,0).result,BrokerResult::Closed);
    }
    /// Separate opt-in test only after an actual official package was fetched
    /// via the independently verified signed metadata chain. Not silently pass.
    #[test]
    #[ignore="requires separately fetched official Debian data and signed provenance QA"]
    fn actual_reviewed_package_data_media_and_hash(){
        let p=std::env::var_os("FRACTURE_REVIEWED_HELLO_PATH").expect("explicit verified package data path");
        let file=std::fs::File::open(p).unwrap();
        let hello=VerifiedHello::from_official_reader(file).unwrap();
        assert_eq!(hello.bytes().len(),PACKAGE_SIZE);assert_eq!(sha_hex(hello.bytes()),PACKAGE_SHA256);
        let mut g=SessionGate::default();let permit=g.reserve_trusted_media(facts(),YES).unwrap();
        let medium=build_trusted_package_media(permit,hello).unwrap();let files=read_files(medium.bytes());
        assert_eq!(files.len(),3);assert_eq!(sha_hex(&files[0].1),PACKAGE_SHA256);
        println!("actual package verified data only, read-only medium bytes={}, sha256={}",medium.bytes().len(),medium.sha256());
    }
}
