//! Explicit, read-only GitHub release discovery. API data are advisory, never
//! executable instructions. Typed package descriptors are a release-engineering
//! contract, not a production Windows deployment implementation.
use crate::locale::Lang;
use serde::Deserialize;
use std::{cmp::Ordering,fmt};
pub const API_PATH:&str="/repos/odium-coder/FRACTURE/releases?per_page=50";
pub const MAX_BODY:usize=1024*1024;
pub const APP_VERSION:Version=Version([0,6,5,1]);
pub const REPO:&str="https://github.com/odium-coder/FRACTURE";
// Exact semantic preview aliases, never stable candidates.
fn semantic_preview_version(tag:&str)->Option<Version>{match tag{
 "v0.6.3-update.preview.2"=>Some(Version([0,6,3,2])),
 "v0.6.3-ui.preview.3"=>Some(Version([0,6,3,3])),
 "v0.6.4-desktop.preview.1"=>Some(Version([0,6,4,1])),
 "v0.6.4-desktop.preview.2"=>Some(Version([0,6,4,2])),
 "v0.6.4-desktop.preview.3"=>Some(Version([0,6,4,3])),
 "v0.6.5-preview.1"=>Some(Version([0,6,5,1])),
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
pub struct Found{pub tag:String,pub version:Version,pub preview:bool,pub size:Option<u64>,pub digest:Option<String>}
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
 let f=Found{tag:r.tag_name,version,preview:r.prerelease,size:candidate.as_ref().map(|x|x.0),digest:candidate.map(|x|x.1)};
 latest(&mut out.latest,&f)?; if !f.preview {latest(&mut out.stable,&f)?;}out.count+=1;
 }Ok(out)}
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
 if let Some(stable)=&self.stable {s+=&format!("{}: {}\n",t("Стабильный выпуск","Stable release"),stable.tag);if let Some(size)=stable.size{s+=&format!("MSIX: {size} {}.\n",t("байт","bytes"))}else{s+=t("Пакета MSIX в этом выпуске нет.\n","This release contains no MSIX package.\n")}}
 else{s+=t("Стабильного пакета для установки нет.\n","There is no stable package to install.\n")}
 if publisher().is_none(){s+=t("Каналу пока не назначен доверенный издатель MSIX. Установка отключена.\n","No trusted MSIX publisher is provisioned for this channel yet. Installation is disabled.\n")}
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
 assert_eq!(a.version("v0.6.5-preview.1"),Some(APP_VERSION));
 assert_eq!(a.version("v0.6.5.1"),Some(APP_VERSION));
 assert_eq!(d.version("desktop-v0.6.3-ui.preview.3"),None);
 assert!(a.version("v0.6.3-ui.preview.4").is_none());
 let cat=p(vec![release(a,"v0.6.3-update.preview.2",true,false),release(a,"v0.6.3.3",true,false),release(a,"v0.6.4.1",true,false),release(a,"v0.6.4.2",true,false),release(a,"v0.6.4.3",true,false),release(a,"v0.6.5.1",true,false)],a).unwrap();
 assert_eq!(cat.latest.as_ref().unwrap().version,APP_VERSION);assert!(cat.stable.is_none());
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
