//! Explicit, read-only GitHub release discovery. API data are advisory, never
//! executable instructions. Typed package descriptors are a release-engineering
//! contract, not a production Windows deployment implementation.
use crate::locale::Lang;
use serde::Deserialize;
use std::{cmp::Ordering,fmt};
pub const API_PATH:&str="/repos/odium-coder/FRACTURE/releases?per_page=50";
pub const MAX_BODY:usize=1024*1024;
pub const APP_VERSION:Version=Version([0,6,6,0]);
// User-facing preview identity; numeric release comparison and Cargo SemVer stay unchanged.
pub const APP_DISPLAY:&str="v0.6.6 Preview";
pub const REPO:&str="https://github.com/odium-coder/FRACTURE";
// Exact semantic preview aliases, never stable candidates.
fn semantic_preview_version(tag:&str)->Option<Version>{match tag{
 "v0.6.3-update.preview.2"=>Some(Version([0,6,3,2])),
 "v0.6.3-ui.preview.3"=>Some(Version([0,6,3,3])),
 "v0.6.4-desktop.preview.1"=>Some(Version([0,6,4,1])),
 "v0.6.4-desktop.preview.2"=>Some(Version([0,6,4,2])),
 "v0.6.4-desktop.preview.3"=>Some(Version([0,6,4,3])),
 "v0.6.5-preview.1"=>Some(Version([0,6,5,1])),
 "v0.6.5-preview.2"=>Some(Version([0,6,5,2])),
 "v0.6.5-preview.3"=>Some(Version([0,6,5,3])),
 _=>None,
}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Component{App,Desktop}
impl Component{
 pub fn name(self)->&'static str{match self {Self::App=>"FRACTURE",Self::Desktop=>"FRACTURE Desktop"}}
 pub fn identity(self)->&'static str{match self {Self::App=>"FRACTURE.LocalAnalyzer",Self::Desktop=>"FRACTURE.GuestDesktop"}}
 fn asset(self)->&'static str{match self {Self::App=>"FRACTURE-App-x64.msix",Self::Desktop=>"FRACTURE-Desktop-x64.msix"}}
 fn version(self,tag:&str)->Option<Version>{if tag.len()>48{return None} if self==Self::App {if let Some(v)=semantic_preview_version(tag){return Some(v)}} let raw=tag.strip_prefix(match self{Self::App=>"v",Self::Desktop=>"desktop-v"})?;
 let raw=if self==Self::App {raw.strip_suffix("BugFix").unwrap_or(raw)}else{raw};Version::parse(raw)}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq,Ord,PartialOrd)]
pub struct Version(pub [u16;4]);
impl Version {pub fn parse(s:&str)->Option<Self>{let mut v=[0;4];let mut n=0;for part in s.split('.') {if n==4||part.is_empty()||part.len()>5||(part.len()>1&&part.starts_with('0'))||!part.as_bytes().iter().all(u8::is_ascii_digit){return None}v[n]=part.parse().ok()?;n+=1} (n>=3).then_some(Self(v))}}
impl fmt::Display for Version{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"{}.{}.{}.{}",self.0[0],self.0[1],self.0[2],self.0[3])}}
#[derive(Deserialize)]
struct Release{tag_name:String,html_url:String,draft:bool,prerelease:bool,assets:Vec<Asset>}
#[derive(Deserialize)]
struct Asset{name:String,browser_download_url:String,state:String,size:u64,#[serde(default)]digest:Option<String>}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Found{pub tag:String,pub version:Version,pub preview:bool,pub size:Option<u64>,pub digest:Option<String>,pub portable:Option<Portable>,pub signed:Option<SignedAssets>}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Catalog{pub latest:Option<Found>,pub stable:Option<Found>,pub count:usize}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error { Limit,Invalid,Ambiguous,Partial,Network,Timeout,Rate,Redirect,Http(u32),Local }
impl Error{pub fn describe(self,l:Lang)->String{match self {
Self::Limit=>l.t("Превышен безопасный предел ответа. Установка заблокирована.","The response limit was exceeded; installation is blocked.").into(),
Self::Invalid|Self::Ambiguous=>l.t("Каталог не прошёл проверку формата или однозначности. Установка заблокирована.","Invalid or ambiguous release metadata; installation is blocked.").into(),
Self::Partial=>l.t("Каталог достиг предела в 50 выпусков. Полнота не подтверждена; установка заблокирована.","The 50-release page limit was reached; completeness is unknown and installation is blocked.").into(),
Self::Rate=>l.t("Лимит запросов GitHub. Повторите позже; автоматических повторов нет.","GitHub rate limit; try again later. No automatic retries.").into(),
Self::Redirect=>l.t("Перенаправление API отклонено.","The API redirect was rejected.").into(),
Self::Timeout=>l.t("Время ожидания GitHub истекло.","GitHub request timed out.").into(),
Self::Network=>l.t("Нет ответа по HTTPS. Проверьте подключение. Проверка сертификата включена.","HTTPS request failed. Check your connection. Certificate validation remains enabled.").into(),
Self::Http(n)=>format!("GitHub HTTP {n}"),
Self::Local=>l.t("Не удалось подтвердить локальную конфигурацию. Установка заблокирована.","Local configuration could not be validated; installation is blocked.").into()}}}
fn latest(slot:&mut Option<Found>,f:&Found)->Result<(),Error>{match slot.as_ref().map(|x|(x.version,!x.preview)).cmp(&Some((f.version,!f.preview))) {Ordering::Less=>*slot=Some(f.clone()),Ordering::Equal=>return Err(Error::Ambiguous),Ordering::Greater=>{}}Ok(())}
pub fn parse(body:&[u8],component:Component)->Result<Catalog,Error>{
 if body.is_empty()||body.len()>MAX_BODY{return Err(Error::Limit)}
 let releases:Vec<Release>=serde_json::from_slice(body).map_err(|_|Error::Invalid)?;
 if releases.len()>=50{return Err(Error::Partial)}
 let mut out=Catalog{latest:None,stable:None,count:0};
 let mut seen=std::collections::BTreeSet::new();
 for r in releases {if r.draft{continue}let Some(version)=component.version(&r.tag_name)else{continue};
 if semantic_preview_version(&r.tag_name).is_some()&&!r.prerelease{return Err(Error::Invalid)}
 if r.html_url!=format!("{REPO}/releases/tag/{}",r.tag_name)||r.assets.len()>64{return Err(Error::Invalid)}
 if !seen.insert((version,r.prerelease)){return Err(Error::Ambiguous)}
 let mut candidate=None;
 for a in r.assets.iter().filter(|a|a.name==component.asset()){
  if candidate.is_some(){return Err(Error::Ambiguous)}
  let hash=a.digest.as_ref().and_then(|s|s.strip_prefix("sha256:")).filter(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))).ok_or(Error::Invalid)?;
  let ceiling=if component==Component::App{256u64<<20}else{2u64<<30};
  if a.browser_download_url!=format!("{REPO}/releases/download/{}/{}",r.tag_name,component.asset())||a.state!="uploaded"||a.size==0||a.size>ceiling{return Err(Error::Invalid)}
  candidate=Some((a.size,hash.to_string()));
 }
 let mut portable=None;
 if component==Component::App {
  let name=format!("FRACTURE-{}-Portable-x64.zip",r.tag_name);
  for a in r.assets.iter().filter(|a|a.name==name){
   if portable.is_some(){return Err(Error::Ambiguous)}
   let hash=a.digest.as_ref().and_then(|s|s.strip_prefix("sha256:")).ok_or(Error::Invalid)?;
   let p=Portable::new(&r.tag_name,version,&a.name,a.size,hash)?;
   if a.state!="uploaded"||a.browser_download_url!=p.url(){return Err(Error::Invalid)}
   portable=Some(p);
  }
 }
 let signed=if component==Component::App {signed_assets(&r.tag_name,version,&r.assets)?}else{None};
 let f=Found{tag:r.tag_name,version,preview:r.prerelease,size:candidate.as_ref().map(|x|x.0),digest:candidate.map(|x|x.1),portable,signed};
 latest(&mut out.latest,&f)?; if !f.preview {latest(&mut out.stable,&f)?;}out.count+=1;
 }Ok(out)}
/// Only exact canonical numeric release names may contain a transactional
/// update. This metadata selects assets; trust comes solely from Ed25519.
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct SignedAssets {version:Version,manifest_size:u64,app_size:u64}
impl SignedAssets {
 pub fn version(&self)->Version{self.version}
 pub fn manifest_size(&self)->u64{self.manifest_size}
 pub fn app_size(&self)->u64{self.app_size}
 pub fn manifest_path(&self)->String{format!("/odium-coder/FRACTURE/releases/download/v{}/FRACTURE-v{}-Update.manifest",self.version,self.version)}
 pub fn signature_path(&self)->String{format!("/odium-coder/FRACTURE/releases/download/v{}/FRACTURE-v{}-Update.sig",self.version,self.version)}
 pub fn app_path(&self)->String{format!("/odium-coder/FRACTURE/releases/download/v{}/FRACTURE-v{}-App-x64.exe",self.version,self.version)}
}
fn signed_assets(tag:&str,v:Version,assets:&[Asset])->Result<Option<SignedAssets>,Error>{
 if tag!=format!("v{v}"){return Ok(None)}
 let names=[format!("FRACTURE-v{v}-Update.manifest"),format!("FRACTURE-v{v}-Update.sig"),format!("FRACTURE-v{v}-App-x64.exe")];
 let mut sizes=[None;3];
 for a in assets {
  if let Some(i)=names.iter().position(|n|n==&a.name){
   if sizes[i].is_some(){return Err(Error::Ambiguous)}
   let ok=a.state=="uploaded"&&a.browser_download_url==format!("{REPO}/releases/download/{tag}/{}",a.name)&&match i{
     0=>a.size>0&&a.size<=crate::signed_update::MAX_MANIFEST as u64,1=>a.size==64,_=>a.size>0&&a.size<=crate::signed_update::MAX_APP};
   if !ok{return Err(Error::Invalid)}sizes[i]=Some(a.size);
  }
 }
 match sizes{[Some(manifest_size),Some(64),Some(app_size)]=>Ok(Some(SignedAssets{version:v,manifest_size,app_size})),_=>Ok(None)}
}
/// Official GitHub asset bytes are advisory data. Even a matching GitHub
/// SHA-256 is not Authenticode or a separate release signature; never execute,
/// extract, overwrite a running binary, or auto-deploy this stage.
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Portable {tag:String,version:Version,name:String,size:u64,digest:String}
impl Portable {
 fn new(tag:&str,version:Version,name:&str,size:u64,digest:&str)->Result<Self,Error>{
  if Component::App.version(tag)!=Some(version)||name!=format!("FRACTURE-{tag}-Portable-x64.zip")||size==0||size>64*1024*1024||digest.len()!=64||!digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(Error::Invalid)}
  Ok(Self{tag:tag.to_owned(),version,name:name.to_owned(),size,digest:digest.to_owned()})
 }
 pub fn version(&self)->Version{self.version}
 pub fn name(&self)->&str{&self.name}
 pub fn size(&self)->u64{self.size}
 pub fn digest(&self)->&str{&self.digest}
 pub fn path(&self)->String{format!("/odium-coder/FRACTURE/releases/download/{}/{}",self.tag,self.name)}
 pub fn url(&self)->String{format!("https://github.com{}",self.path())}
 pub fn stage_name(&self)->String{format!("{}.stage",self.name)}
 pub fn verify(&self,mut source:impl std::io::Read,mut out:impl std::io::Write)->Result<(),Error>{
  use sha2::{Digest,Sha256};
  let mut hash=Sha256::new();let mut count=0u64;let mut buf=vec![0u8;65536];
  loop {
   let nmax=(self.size-count+1).min(buf.len()as u64)as usize;
   let n=source.read(&mut buf[..nmax]).map_err(|_|Error::Network)?;
   if n==0{break}if n as u64>self.size-count{return Err(Error::Invalid)}
   hash.update(&buf[..n]);out.write_all(&buf[..n]).map_err(|_|Error::Local)?;count+=n as u64;
  }
  if count!=self.size||format!("{:x}",hash.finalize())!=self.digest{return Err(Error::Invalid)}
  out.flush().map_err(|_|Error::Local)
 }
}
pub const CDN_HOST:&str="release-assets.githubusercontent.com";
/// One observed canonical GitHub release CDN redirect. No URL credentials,
/// ports, other host, fragment, escapes in the path, or second redirect.
pub fn cdn_path(location:&str)->Result<&str,Error>{
 let prefix="https://release-assets.githubusercontent.com";
 let tail=location.strip_prefix(prefix).ok_or(Error::Redirect)?;
 if location.len()>8192||location.bytes().any(|b|!b.is_ascii_graphic()||matches!(b,b'\\'|b'#'|b'<'|b'>'|b'"')){return Err(Error::Redirect)}
 let (base,query)=tail.split_once('?').ok_or(Error::Redirect)?;
 if query.is_empty(){return Err(Error::Redirect)}
 let p=base.strip_prefix("/github-production-release-asset/").or_else(||base.strip_prefix("/github-production-release-asset-2e65be/")).ok_or(Error::Redirect)?;
 let (id,file)=p.split_once('/').ok_or(Error::Redirect)?;
 if id.is_empty()||!id.bytes().all(|b|b.is_ascii_digit())||file.len()!=36||!file.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_hexdigit()}){return Err(Error::Redirect)}
 Ok(tail)
}
pub fn zip_http_response(status:u32,headers:&str,size:u64)->Result<(),Error>{
 if status!=200{return Err(Error::Http(status))}
 if headers.len()>32768{return Err(Error::Limit)}
 let mut length=None;let mut encoding=false;
 for line in headers.lines().skip(1){
  if line.is_empty(){continue}
  let (k,v)=line.split_once(':').ok_or(Error::Invalid)?;let v=v.trim();
  if k.eq_ignore_ascii_case("Content-Length"){
   if length.is_some()||v.is_empty()||!v.bytes().all(|b|b.is_ascii_digit()){return Err(Error::Invalid)}length=Some(v.parse::<u64>().map_err(|_|Error::Invalid)?);
  }else if k.eq_ignore_ascii_case("Content-Encoding"){
   if encoding||!v.eq_ignore_ascii_case("identity"){return Err(Error::Invalid)}encoding=true;
  }else if k.eq_ignore_ascii_case("Transfer-Encoding")||k.eq_ignore_ascii_case("Content-Range"){return Err(Error::Invalid)}
 }
 if length!=Some(size){return Err(Error::Invalid)}Ok(())
}
pub const UPDATE_CONSENT_ON:&[u8]=b"startup-update-v1=allow\n";
pub const UPDATE_CONSENT_OFF:&[u8]=b"startup-update-v1=deny\n";
pub fn parse_update_consent(b:&[u8])->Option<bool>{match b{UPDATE_CONSENT_ON=>Some(true),UPDATE_CONSENT_OFF=>Some(false),_=>None}}
/// Compile-time owner-provided production certificate subject. Never derived
/// from a network response, a registry value, the filename or user input.
pub fn publisher()->Option<&'static str>{option_env!("FRACTURE_MSIX_PUBLISHER").filter(|s|valid_publisher(s))}
fn valid_publisher(s:&str)->bool{
 // This channel only accepts a conservative subset of conventional X.500
 // subjects. OIDs, the Windows unsigned-package marker, escapes, and XML
 // metacharacters are not supported. Never silently weaken a rejected pin.
 let mut seen=std::collections::BTreeSet::new();
 if !s.starts_with("CN=")||s.len()>200||s.chars().any(char::is_control){return false}
 s.split(',').all(|pair|{
    let Some((key,value))=pair.trim_start().split_once('=')else{return false};
    matches!(key,"CN"|"O"|"OU"|"L"|"S"|"ST"|"C"|"STREET"|"POSTALCODE"|"SERIALNUMBER")
    &&seen.insert(key)&&!value.is_empty()&&value.trim()==value
    &&value.chars().all(|ch|ch.is_alphanumeric()||" ._-".contains(ch))
 })
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Installed{Version(Version),NotInstalled,Unknown}
impl Catalog{
 pub fn available_signed(&self,local:Installed)->Option<&SignedAssets>{
  let f=self.latest.as_ref()?;let Installed::Version(v)=local else{return None};
  if f.version<=v{return None}f.signed.as_ref()
 }
 pub fn available_portable(&self,local:Installed)->Option<&Portable>{
  let f=self.latest.as_ref()?;
  let Installed::Version(v)=local else{return None};
  if f.version<=v{return None}
  f.portable.as_ref().filter(|p|p.version==f.version)
 }
 // A prerelease may be displayed but never deployed. Never fall back from
 // a newer stable release with no package to an older stable package.
 pub fn action<'a>(&'a self,local:Installed,component:Component,issuer:Option<&str>)->Option<&'a Found>{
  let f=self.stable.as_ref()?; if !issuer.is_some_and(valid_publisher)||f.preview||semantic_preview_version(&f.tag).is_some()||f.digest.is_none()||f.size.is_none(){return None}
  match local{Installed::Version(v) if f.version>v=>Some(f),Installed::NotInstalled if component==Component::Desktop=>Some(f),_=>None}
 }
 pub fn describe(&self,c:Component,installed:Installed,l:Lang)->String{
 let t=|a,b|l.t(a,b);let mut s=format!("{} · GitHub\n",c.name());
 let local=match installed{Installed::Version(v)=>v.to_string(),Installed::NotInstalled=>t("не установлен","not installed").into(),Installed::Unknown=>t("не подтверждена","not verified").into()};
 if c==Component::App{s+=&format!("{}: {}.\n",t("Текущая сборка","Running build"),env!("CARGO_PKG_VERSION"));}
 s+=&format!("{}: {local}.\n",t("Локальная числовая версия","Local numeric version"));
 if let Some(f)=&self.latest{s+=&format!("{}: {}{}\n",t("Последний опубликованный выпуск","Latest published release"),f.tag,if f.preview{" (Preview)"}else{""});if let Installed::Version(v)=installed {if f.version<v{s+=t("Установленная версия новее; понижение запрещено.\n","The local version is newer; downgrades are blocked.\n")}else if f.version==v{s+=t("Числовые версии совпадают; замена не требуется.\n","Version numbers match; no replacement needed.\n")}}}
 else{s+=t("Для этого компонента нет опубликованных выпусков.\n","No published release for this component.\n")}
 if c==Component::App {
  if let Some(a)=self.available_signed(installed){s+=&format!("{}: v{}.\n",t("Найден комплект для подписанного обновления; подпись проверяется до загрузки EXE","Signed-update asset set found; signature is verified before EXE download"),a.version());}
  if let Some(p)=self.available_portable(installed){s+=&format!("{}: {} ({} {}).\n",t("Доступен ZIP для явной загрузки","ZIP available for explicit download"),p.name(),p.size(),t("байт","bytes"));}
  s+=t("Проверка SHA-256 по GitHub подтверждает целостность загрузки, а не подпись издателя. ZIP сохраняется без распаковки и исполнения.\n","SHA-256 from GitHub verifies download integrity, not publisher signature. The ZIP is staged without extraction or execution.\n");
 }
 if let Some(stable)=&self.stable {s+=&format!("{}: {}\n",t("Стабильный выпуск","Stable release"),stable.tag);if let Some(size)=stable.size{s+=&format!("MSIX: {size} {}.\n",t("байт","bytes"))}else{s+=t("Пакета MSIX в этом выпуске нет.\n","This release contains no MSIX package.\n")}}
 else{s+=t("Стабильного пакета для установки нет.\n","There is no stable package to install.\n")}
 if publisher().is_none(){s+=t("Каналу MSIX не назначен издатель. Установка MSIX отключена; отдельно проверяются подписанные управляемые обновления.\n","No MSIX publisher is provisioned. MSIX installation is disabled; managed signed updates have a separate verification path.\n")}
 if publisher().is_some(){s+=t("Установка пакетов в этом Preview отключена до проверки механизма развёртывания на Windows.\n","Package installation is disabled in this Preview until native Windows deployment is verified.\n")}
 if c==Component::Desktop{s+=t("Встроенное демо Mini OS не является установленным Desktop.\n","The built-in Mini OS demo is not an installed Desktop.\n")}
 s+=t("Проверка читает только метаданные. Файлы не отправлены, программы не загружены и не запущены.","Checking reads metadata only. No file was sent and no program was downloaded or executed.");s
 }}
/// Build a local XML descriptor rather than following a remotely supplied
/// .appinstaller document. Only the exact fixed package identity, numeric
/// version, build-time publisher, and validated GitHub asset are allowed.
pub fn descriptor(c:Component,found:&Found,issuer:&str,self_uri:&str)->Result<String,Error>{
 let expected=c.version(&found.tag).ok_or(Error::Invalid)?;
 if found.preview||semantic_preview_version(&found.tag).is_some()||found.version!=expected||!valid_publisher(issuer)||found.size.is_none()||found.digest.is_none()||!self_uri.starts_with("file:///")||!self_uri.bytes().all(|b|b.is_ascii_alphanumeric()||b":/._-%~".contains(&b)){return Err(Error::Invalid)}
 Ok(format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<AppInstaller xmlns=\"http://schemas.microsoft.com/appx/appinstaller/2018\" Version=\"{}\" Uri=\"{}\">\n<MainPackage Name=\"{}\" Publisher=\"{}\" Version=\"{}\" ProcessorArchitecture=\"x64\" Uri=\"{}/releases/download/{}/{}\"/>\n</AppInstaller>\n",found.version,self_uri,c.identity(),issuer,found.version,REPO,found.tag,c.asset()))
}

#[cfg(test)]mod tests{
 use super::*; use serde_json::{json,Value};
 fn release(c:Component,tag:&str,pre:bool,msix:bool)->Value{
 let a=if msix{vec![json!({"name":c.asset(),"browser_download_url":format!("{REPO}/releases/download/{tag}/{}",c.asset()),"state":"uploaded","size":128,"digest":format!("sha256:{}","a".repeat(64))})]}else{vec![]};
 json!({"tag_name":tag,"html_url":format!("{REPO}/releases/tag/{tag}"),"draft":false,"prerelease":pre,"assets":a})
 }
 fn p(v:Vec<Value>,c:Component)->Result<Catalog,Error>{parse(&serde_json::to_vec(&v).unwrap(),c)}
 #[test]fn version_grammar_order(){assert!(Version::parse("0.10.0").unwrap()>Version::parse("0.9.99").unwrap());
 for bad in ["1","1.2","01.2.3","1.2.3.",".1.2.3","v1.2.3","1.2.3.65536","0.2.3/a","1.2.3-rc","1.2.3.4.5","１.２.３"]{assert!(Version::parse(bad).is_none(),"{bad}");}
 assert_eq!(Component::App.version("v0.6.2.5BugFix"),Some(Version([0,6,2,5])));
 assert!(Component::Desktop.version("v1.2.3").is_none());assert!(Component::App.version("desktop-v1.2.3").is_none());}
 #[test]fn exact_semantic_preview_aliases_are_advisory_only(){
 let a=Component::App; let d=Component::Desktop;
 assert_eq!(a.version("v0.6.3-update.preview.2"),Some(Version([0,6,3,2])));
 assert_eq!(a.version("v0.6.3-ui.preview.3"),Some(Version([0,6,3,3])));
 assert_eq!(a.version("v0.6.3.3"),Some(Version([0,6,3,3])));
 assert_eq!(a.version("v0.6.4-desktop.preview.1"),Some(Version([0,6,4,1])));
 assert_eq!(a.version("v0.6.4.1"),Some(Version([0,6,4,1])));
 assert_eq!(a.version("v0.6.4-desktop.preview.2"),Some(Version([0,6,4,2])));
 assert_eq!(a.version("v0.6.4.2"),Some(Version([0,6,4,2])));
 assert_eq!(a.version("v0.6.4-desktop.preview.3"),Some(Version([0,6,4,3])));
 assert_eq!(a.version("v0.6.4.3"),Some(Version([0,6,4,3])));
 assert_eq!(a.version("v0.6.5-preview.1"),Some(Version([0,6,5,1])));
 assert_eq!(a.version("v0.6.5-preview.2"),Some(Version([0,6,5,2])));
 assert_eq!(a.version("v0.6.5-preview.3"),Some(Version([0,6,5,3])));
 assert_eq!(a.version("v0.6.5.1"),Some(Version([0,6,5,1])));
 assert_eq!(a.version("v0.6.5.2"),Some(Version([0,6,5,2])));
 assert_eq!(a.version("v0.6.5.3"),Some(Version([0,6,5,3])));
 assert_eq!(a.version("v0.6.6.0"),Some(APP_VERSION));
 assert_eq!(d.version("desktop-v0.6.3-ui.preview.3"),None);
 assert!(a.version("v0.6.3-ui.preview.4").is_none());
 let cat=p(vec![release(a,"v0.6.3-update.preview.2",true,false),release(a,"v0.6.3.3",true,false),release(a,"v0.6.4.1",true,false),release(a,"v0.6.4.2",true,false),release(a,"v0.6.4.3",true,false),release(a,"v0.6.5.1",true,false)],a).unwrap();
 assert_eq!(cat.latest.as_ref().unwrap().version,Version([0,6,5,1]));assert!(cat.stable.is_none());
 assert!(cat.action(Installed::Version(Version([0,6,3,0])),a,Some("CN=Test")).is_none());
 assert_eq!(p(vec![release(a,"v0.6.3-update.preview.2",false,true)],a),Err(Error::Invalid));
 assert_eq!(p(vec![release(a,"v0.6.3-ui.preview.3",false,true)],a),Err(Error::Invalid));
 assert_eq!(p(vec![release(a,"v0.6.4-desktop.preview.1",false,true)],a),Err(Error::Invalid));
 assert_eq!(p(vec![release(a,"v0.6.4-desktop.preview.2",false,true)],a),Err(Error::Invalid));
 assert_eq!(p(vec![release(a,"v0.6.4-desktop.preview.3",false,true)],a),Err(Error::Invalid));
 assert_eq!(p(vec![release(a,"v0.6.5-preview.1",false,true)],a),Err(Error::Invalid));
 }
 #[test]fn advisory_preview_not_deployable(){let a=Component::App;let q=p(vec![release(a,"v0.6.2.5BugFix",true,false)],a).unwrap();
 assert_eq!(q.latest.as_ref().unwrap().tag,"v0.6.2.5BugFix");assert!(q.stable.is_none());assert!(q.action(Installed::Version(APP_VERSION),a,Some("CN=Test Publisher")).is_none());assert!(q.describe(a,Installed::Version(APP_VERSION),Lang::Ru).contains("понижение"));}
 #[test]fn newer_missing_package_never_falls_back(){let a=Component::App;let q=p(vec![release(a,"v0.8.0",false,false),release(a,"v0.7.0",false,true)],a).unwrap();assert!(q.action(Installed::Version(APP_VERSION),a,Some("CN=Test")).is_none());}
 #[test]fn no_cross_channel_or_install_of_prerelease(){let d=Component::Desktop;let q=p(vec![release(Component::App,"v8.0.0",false,true),release(d,"desktop-v0.2.0",false,true),release(d,"desktop-v0.3.0",true,true)],d).unwrap();assert_eq!(q.count,2);assert_eq!(q.latest.as_ref().unwrap().tag,"desktop-v0.3.0");let i=Some("CN=Test Publisher");assert_eq!(q.action(Installed::NotInstalled,d,i).unwrap().tag,"desktop-v0.2.0");assert!(q.action(Installed::Unknown,d,i).is_none());assert!(q.action(Installed::Version(Version([0,2,0,0])),d,i).is_none());assert!(q.action(Installed::NotInstalled,d,None).is_none());}
 #[test]fn digest_and_url_fail_closed(){let a=Component::App;for (key,v) in [("browser_download_url",json!("https://github.com.invalid/other/update.msix")),("digest",json!(null)),("digest",json!("sha256:bad")),("state",json!("open")),("size",json!(0)),("size",json!(268435457))]{let mut r=release(a,"v1.0.0",false,true);r["assets"][0][key]=v;assert_eq!(p(vec![r],a),Err(Error::Invalid),"{key}");}}
 #[test]fn duplicate_wrong_repo_and_truncation(){let a=Component::App;let mut r=release(a,"v1.2.3",false,true);assert_eq!(p(vec![r.clone(),r.clone()],a),Err(Error::Ambiguous));let extra=r["assets"][0].clone();r["assets"].as_array_mut().unwrap().push(extra);assert_eq!(p(vec![r],a),Err(Error::Ambiguous));
 let mut r=release(a,"v1.2.3",false,true);r["html_url"]=json!("https://github.com/example/FRACTURE/releases/tag/v1.2.3");assert_eq!(p(vec![r],a),Err(Error::Invalid));assert_eq!(p(vec![release(a,"v1.2.3",false,true);50],a),Err(Error::Partial));assert_eq!(parse(&vec![0;MAX_BODY+1],a),Err(Error::Limit));}
 #[test]fn stable_descriptor_exact_identity_and_no_background(){let a=Component::App;let q=p(vec![release(a,"v1.2.3",false,true)],a).unwrap();let issuer="CN=FRACTURE Test";let f=q.action(Installed::Version(APP_VERSION),a,Some(issuer)).unwrap();
 assert!(valid_publisher("CN=FRACTURE Mint, O=FRACTURE, C=US"));
 assert!(!valid_publisher("CN=Demo, OID.2.25.311729368913984317654407730594956997722=1"));
 assert!(!valid_publisher("CN=Demo, CN=Other"));
 let xml=descriptor(a,f,issuer,"file:///C:/preview/up.appinstaller").unwrap();assert!(xml.contains("FRACTURE.LocalAnalyzer"));assert!(xml.contains("Version=\"1.2.3.0\""));assert!(xml.contains("https://github.com/odium-coder/FRACTURE/releases/download/v1.2.3/FRACTURE-App-x64.msix"));for forbidden in ["ForceUpdateFromAnyVersion","AutomaticBackgroundTask","OnLaunch","http://github.com"]{assert!(!xml.contains(forbidden))}
 assert!(descriptor(a,f,"CN=bad&evil","file:///C:/safe.appinstaller").is_err());assert!(descriptor(a,f,issuer,"https://example.org/anything").is_err());assert!(descriptor(Component::Desktop,f,issuer,"file:///C:/safe.appinstaller").is_err());
 assert!(q.action(Installed::Version(Version([2,0,0,0])),a,Some(issuer)).is_none());assert!(q.action(Installed::NotInstalled,a,Some(issuer)).is_none());}
}

#[cfg(test)]
mod portable_tests{
 use super::*;use serde_json::{json,Value};use sha2::{Digest,Sha256};
 const TAG:&str="v0.6.9.2";
 const BODY:&[u8]=b"benign portable fixture bytes";
 fn release()->Value{let name=format!("FRACTURE-{TAG}-Portable-x64.zip");json!({"tag_name":TAG,"html_url":format!("{REPO}/releases/tag/{TAG}"),"draft":false,"prerelease":true,"assets":[{"name":name,"browser_download_url":format!("{REPO}/releases/download/{TAG}/{name}"),"state":"uploaded","size":BODY.len(),"digest":format!("sha256:{:x}",Sha256::digest(BODY))}]})}
 fn catalog(r:Value)->Result<Catalog,Error>{parse(&serde_json::to_vec(&vec![r]).unwrap(),Component::App)}
 #[test]fn actual_preview_asset_detected_but_not_installed(){
  let q=catalog(release()).unwrap();let local=Installed::Version(Version([0,6,4,1]));
  let p=q.available_portable(local).unwrap();assert_eq!(p.version(),Version([0,6,9,2]));assert!(p.stage_name().ends_with(".zip.stage"));
  assert!(q.action(local,Component::App,Some("CN=Test")).is_none());
  assert!(q.available_portable(Installed::Version(Version([0,6,9,2]))).is_none());
  assert!(q.available_portable(Installed::Version(Version([1,0,0,0]))).is_none());
  assert!(q.available_portable(Installed::Unknown).is_none());
  let mut out=vec![];p.verify(BODY,&mut out).unwrap();assert_eq!(out,BODY);
  for bad in [b"wrong".as_slice(),&BODY[..BODY.len()-1],&[BODY,b"x"].concat()]{assert!(p.verify(bad,Vec::new()).is_err())}
 }
 #[test]fn asset_metadata_tampering_blocks_even_preview(){
  for(k,v)in[("size",json!(0)),("size",json!(67_108_865)),("digest",json!(null)),("digest",json!("sha256:bad")),("browser_download_url",json!("https://evil.example/FRACTURE.zip")),("state",json!("new"))]{
   let mut q=release();q["assets"][0][k]=v;assert!(catalog(q).is_err(),"{k}");
  }
  let mut r=release();let a=r["assets"][0].clone();r["assets"].as_array_mut().unwrap().push(a);assert_eq!(catalog(r),Err(Error::Ambiguous));
 }
 #[test]fn transport_no_arbitrary_or_second_hop(){
  let url="https://release-assets.githubusercontent.com/github-production-release-asset/123/703cf744-97db-423c-8671-4ea1f23aabb6?a=x%2Fy&test=123";
  assert!(cdn_path(url).is_ok());
  for b in [url.replace("https","http"),url.replace("githubusercontent.com","githubusercontent.com.evil"),url.replace("githubusercontent.com","githubusercontent.com:443"),url.replace("/123/","/../"),url.replace("/123/","/123/%2e%2e/"),format!("{url}#f"),format!("{url}\\x"),format!("{url}\n")]{assert!(cdn_path(&b).is_err(),"{b}")}
  let h="HTTP/1.1 200 OK\r\nContent-Length: 10\r\n";
  assert!(zip_http_response(200,h,10).is_ok());assert!(zip_http_response(302,h,10).is_err());
  assert!(zip_http_response(200,h,9).is_err());
  for suffix in ["Content-Encoding: gzip\r\n","Transfer-Encoding: chunked\r\n","Content-Length: 10\r\n","Content-Range: bytes 0-9/10\r\n"]{assert!(zip_http_response(200,&format!("{h}{suffix}"),10).is_err())}
 }
 #[test]fn startup_preference_separate_and_affirmative_only(){
  assert_eq!(parse_update_consent(UPDATE_CONSENT_ON),Some(true));assert_eq!(parse_update_consent(UPDATE_CONSENT_OFF),Some(false));
  for bad in [b"".as_slice(),b"allow",crate::av::AUTO_CONSENT_ON,b"startup-update-v1=allow",b"startup-update-v1=allow\nextra"]{assert_eq!(parse_update_consent(bad),None)}
 }
}


#[cfg(test)]
mod signed_asset_tests {
 use super::*;use serde_json::json;
 fn p_older_signed()->Catalog{
  let tag="v0.6.5.2";
  let mk=|suffix:&str,size:u64|{let name=format!("FRACTURE-{tag}-{suffix}");json!({"name":name,"size":size,"state":"uploaded","browser_download_url":format!("{REPO}/releases/download/{tag}/{name}")})};
  parse(&serde_json::to_vec(&[json!({"tag_name":tag,"html_url":format!("{REPO}/releases/tag/{tag}"),"draft":false,"prerelease":true,"assets":[mk("Update.manifest",150),mk("Update.sig",64),mk("App-x64.exe",1024)]})]).unwrap(),Component::App).unwrap()
 }
 #[test]fn canonical_complete_set_only_advertises_candidate(){
  let v="0.6.6.1";let tag=format!("v{v}");let mk=|suffix:&str,size:u64|{let name=format!("FRACTURE-{tag}-{suffix}");json!({"name":name,"size":size,"state":"uploaded","browser_download_url":format!("{REPO}/releases/download/{tag}/{name}")})};
  let mut r=json!({"tag_name":tag,"html_url":format!("{REPO}/releases/tag/{tag}"),"draft":false,"prerelease":true,"assets":[mk("Update.manifest",150),mk("Update.sig",64),mk("App-x64.exe",1024)]});
  let check=|r:&serde_json::Value|parse(&serde_json::to_vec(&[r]).unwrap(),Component::App);
  let current=Installed::Version(APP_VERSION);
  let older=p_older_signed();
  assert!(older.available_signed(current).is_none(),"signed older package cannot downgrade .6.6 Preview");
  let c=check(&r).unwrap();let a=c.available_signed(current).unwrap();assert_eq!(a.version(),Version([0,6,6,1]));
  assert!(c.available_signed(Installed::Version(Version([0,6,6,1]))).is_none());
  assert!(c.action(current,Component::App,None).is_none(),"metadata cannot deploy");
  r["assets"][1]["size"]=json!(63);assert!(check(&r).is_err());r["assets"][1]["size"]=json!(64);
  r["assets"][0]["browser_download_url"]=json!("https://evil.invalid/update.manifest");assert!(check(&r).is_err());
  r["assets"].as_array_mut().unwrap().clear();assert!(check(&r).unwrap().available_signed(current).is_none());
 }
 #[test]fn canonical_0660_transaction_catalog_for_existing_older_client(){
  let canonical="v0.6.6.0";let make=|tag:&str|{
   let asset=|suffix:&str,size:u64|{let name=format!("FRACTURE-{tag}-{suffix}");json!({"name":name,"size":size,"state":"uploaded","browser_download_url":format!("{REPO}/releases/download/{tag}/{name}")})};
   json!({"tag_name":tag,"html_url":format!("{REPO}/releases/tag/{tag}"),"draft":false,"prerelease":true,"assets":[asset("Update.manifest",150),asset("Update.sig",64),asset("App-x64.exe",1024)]})
  };
  let parse_items=|items:&[serde_json::Value]|parse(&serde_json::to_vec(items).unwrap(),Component::App);
  let r=make(canonical);let c=parse_items(&[r.clone()]).unwrap();
  for old in [Version([0,6,5,2]),Version([0,6,5,3])]{let a=c.available_signed(Installed::Version(old)).unwrap();assert_eq!(a.version(),APP_VERSION);
   assert_eq!(a.app_path(),"/odium-coder/FRACTURE/releases/download/v0.6.6.0/FRACTURE-v0.6.6.0-App-x64.exe");
   assert_eq!(a.manifest_path(),"/odium-coder/FRACTURE/releases/download/v0.6.6.0/FRACTURE-v0.6.6.0-Update.manifest");
   assert_eq!(a.signature_path(),"/odium-coder/FRACTURE/releases/download/v0.6.6.0/FRACTURE-v0.6.6.0-Update.sig");}
  assert!(c.available_signed(Installed::Version(APP_VERSION)).is_none());
  let alias=make("v0.6.6");
  assert!(parse_items(&[alias.clone()]).unwrap().available_signed(Installed::Version(Version([0,6,5,2]))).is_none());
  assert_eq!(parse_items(&[r,alias]),Err(Error::Ambiguous));
 }

}

pub const HOURLY_CHECK_SECS:u64=3600;
/// New unset preference enables only metadata checks. Malformed/inaccessible
/// settings and an explicit earlier denial fail closed.
pub fn hourly_enabled(persisted:Result<Option<bool>,impl std::fmt::Debug>)->bool {
    matches!(persisted,Ok(None)|Ok(Some(true)))
}
#[derive(Clone,Copy,Debug)]
pub struct HourlyChecks{next:u64}
impl HourlyChecks{
    pub fn new(open_secs:u64,update_health:bool)->Self{Self{next:open_secs.saturating_add(if update_health{HOURLY_CHECK_SECS}else{0})}}
    pub fn due(&self,now:u64,enabled:bool,busy:bool)->bool{enabled&&!busy&&now>=self.next}
    pub fn checked(&mut self,now:u64){self.next=now.saturating_add(HOURLY_CHECK_SECS)}
    pub fn enabled_now(&mut self,now:u64){self.next=now}
}
#[cfg(test)]
mod hourly_tests{
 use super::*;
 #[test]fn unset_on_explicit_off_invalid_off_first_and_every_hour_no_overlap(){
  assert!(hourly_enabled(Ok::<_,()>(None)));assert!(hourly_enabled(Ok::<_,()>(Some(true))));
  assert!(!hourly_enabled(Ok::<_,()>(Some(false))));assert!(!hourly_enabled(Err::<Option<bool>,_>("bad record")));
  let mut c=HourlyChecks::new(0,false);assert!(c.due(0,true,false));assert!(!c.due(0,false,false));assert!(!c.due(0,true,true));
  c.checked(0);assert!(!c.due(3599,true,false));assert!(c.due(3600,true,false));assert!(!c.due(3600,true,true));
  c.checked(3605);assert!(!c.due(7200,true,false));assert!(c.due(7205,true,false));
  c.enabled_now(7201);assert!(c.due(7201,true,false));
  assert!(!HourlyChecks::new(0,true).due(0,true,false));
 }
}
