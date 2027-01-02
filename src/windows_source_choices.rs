//! Truthful source chooser. No downloader, arbitrary URL, script execution,
//! license check, upstream availability probe or region bypass.
use crate::{locale::Lang,windows_guest_plan::{MediaKey,reviewed_reference}};
pub const FIDO_REFERENCE:&str="https://github.com/pbatard/Fido";
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum Source{MicrosoftIso,MicrosoftDirect,LocalIso,CreationTool,FidoReference}
pub const SOURCES:[Source;5]=[Source::MicrosoftIso,Source::MicrosoftDirect,Source::LocalIso,Source::CreationTool,Source::FidoReference];
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum State{UserAction,NeedsOfficialLink,LocalPicker,ReferenceOnly,NotForVersion,NotReviewed}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum Action{OfficialIsoPage,DirectTransferDialog,LocalPicker,OfficialCreationToolPage,ThirdPartyReference}
impl Source{
 pub fn title(self,l:Lang)->&'static str{match self{
  Self::MicrosoftIso=>"Microsoft · ISO",Self::MicrosoftDirect=>l.t("Microsoft · Прямая HTTPS-ссылка","Microsoft · Direct HTTPS link"),Self::LocalIso=>l.t("Локальный ISO","Local ISO"),Self::CreationTool=>"Microsoft · Media Creation Tool",Self::FidoReference=>"Fido · pbatard"
 }}
 pub fn state(self,key:MediaKey)->State{if reviewed_reference(key).is_none(){return State::NotReviewed}match self{
  Self::MicrosoftIso=>State::UserAction,Self::MicrosoftDirect if key.is_win10()=>State::NeedsOfficialLink,Self::MicrosoftDirect=>State::NotForVersion,Self::LocalIso=>State::LocalPicker,Self::CreationTool if key.is_win10()=>State::UserAction,Self::CreationTool=>State::NotForVersion,Self::FidoReference=>State::ReferenceOnly
 }}
 pub fn status(self,l:Lang,key:MediaKey)->&'static str{match self.state(key){
  State::UserAction=>l.t("Требуется действие","User action needed"),State::NeedsOfficialLink=>l.t("Нужна свежая официальная ссылка","Fresh official link required"),State::LocalPicker=>l.t("Выбор файла","File picker"),State::ReferenceOnly=>l.t("Только справка","Reference only"),State::NotForVersion=>l.t("Не для этой версии","Not for this version"),State::NotReviewed=>l.t("Не подтверждено","Not reviewed")
 }}
 pub fn details(self,l:Lang,key:MediaKey)->&'static str{match self{
  Self::MicrosoftIso=>l.t("Официальный сайт · ручная загрузка · доступность не проверена","Official site · manual download · availability unverified"),
  Self::MicrosoftDirect if key.is_win10()=>l.t("Проверка ссылки, папка, согласие · полная передача не проверена","Link check, folder, consent · full transfer unverified"),
  Self::MicrosoftDirect=>l.t("Прямая передача пока не реализована для Windows 11","Direct transfer not implemented for Windows 11"),
  Self::LocalIso=>l.t("Уже полученный легальный образ · полная проверка SHA-256","Lawfully acquired image · full SHA-256 verification"),
  Self::CreationTool if key.is_win10()=>l.t("Инструкция Microsoft · инструмент не запускается","Microsoft instructions · no tool execution"),
  Self::CreationTool=>l.t("Этот маршрут предусмотрен только для Windows 10","This route is for Windows 10 only"),
  Self::FidoReference=>l.t("Сторонний проект · без интеграции, исполнения или загрузки","Third-party project · no integration, execution or download")
 }}
 pub fn action(self,key:MediaKey,explicit:bool)->Option<Action>{if !explicit||matches!(self.state(key),State::NotForVersion|State::NotReviewed){return None}Some(match self{Self::MicrosoftIso=>Action::OfficialIsoPage,Self::MicrosoftDirect=>Action::DirectTransferDialog,Self::LocalIso=>Action::LocalPicker,Self::CreationTool=>Action::OfficialCreationToolPage,Self::FidoReference=>Action::ThirdPartyReference})}
 /// During a Debian worker only read-only local preparation and references
 /// remain available. No simultaneous Windows transfer can start.
 pub fn session_action(self,key:MediaKey,explicit:bool,allow_mutation:bool)->Option<Action>{
  let a=self.action(key,explicit)?;if a==Action::DirectTransferDialog&&!allow_mutation{None}else{Some(a)}
 }
 pub fn session_status(self,l:Lang,key:MediaKey,allow_mutation:bool)->&'static str{
  if self==Self::MicrosoftDirect&&!allow_mutation&&matches!(self.state(key),State::NeedsOfficialLink){l.t("Дождитесь окончания Debian","Wait for Debian to finish")}else{self.status(l,key)}
 }
 pub fn session_details(self,l:Lang,key:MediaKey,allow_mutation:bool)->&'static str{
  if self==Self::MicrosoftDirect&&!allow_mutation&&matches!(self.state(key),State::NeedsOfficialLink){l.t("Только просмотр · после завершения откройте окно снова","Read-only · reopen after the operation finishes")}else{self.details(l,key)}
 }
}

/// Shared dialog-unit geometry used by both template and dynamic filtering.
pub const DIALOG_W:u16=394;pub const DIALOG_H:u16=273;pub const CARD_Y:u16=49;pub const CARD_H:u16=32;pub const CARD_STEP:u16=36;pub const SUMMARY_Y:u16=231;pub const LINK_Y:u16=249;pub const CLOSE_Y:u16=247;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct CardRect{pub x:u16,pub y:u16,pub w:u16,pub h:u16}
pub fn card_rect(index:usize)->Option<CardRect>{if index>=SOURCES.len(){return None}let y=CARD_Y+(index as u16)*CARD_STEP;Some(CardRect{x:12,y,w:DIALOG_W-24,h:CARD_H})}
/// Search never modifies a URL, a media key or a backend decision.
pub fn filtered(query:&str,l:Lang,key:MediaKey)->Vec<Source>{session_filter(query,l,key,true)}
pub fn session_filter(query:&str,l:Lang,key:MediaKey,allow_mutation:bool)->Vec<Source>{let q=query.trim().to_lowercase();if q.len()>512{return Vec::new()} SOURCES.iter().copied().filter(|s|{
 let search=format!("{} {} {} {} {} {}",s.title(l),s.session_status(l,key,allow_mutation),s.session_details(l,key,allow_mutation),s.title(Lang::En),s.title(Lang::Ru),s.session_details(Lang::En,key,allow_mutation)).to_lowercase();q.is_empty()||q.split_whitespace().all(|word|search.contains(word))
 }).collect()}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn honest_modes_and_actions(){for k in crate::windows_iso_preflight::LANGUAGES{for s in SOURCES{assert_eq!(s.action(k,false),None)}assert_eq!(Source::MicrosoftIso.state(k),State::UserAction);assert_eq!(Source::MicrosoftDirect.action(k,true),k.is_win10().then_some(Action::DirectTransferDialog));assert_eq!(Source::LocalIso.state(k),State::LocalPicker);assert_eq!(Source::FidoReference.state(k),State::ReferenceOnly);assert_eq!(Source::FidoReference.action(k,true),Some(Action::ThirdPartyReference));assert_eq!(Source::CreationTool.action(k,true),k.is_win10().then_some(Action::OfficialCreationToolPage));}for s in SOURCES{assert_eq!(s.state(MediaKey::NotChosen),State::NotReviewed);assert_eq!(s.action(MediaKey::NotChosen,true),None)}}
 #[test]fn debian_work_blocks_only_new_direct_transfer(){for k in crate::windows_iso_preflight::LANGUAGES{for s in SOURCES{let normal=s.action(k,true);assert_eq!(s.session_action(k,true,true),normal);let read_only=if s==Source::MicrosoftDirect{None}else{normal};assert_eq!(s.session_action(k,true,false),read_only);assert_eq!(s.session_action(k,false,false),None)}}let k=MediaKey::RetailWin10RuX64;assert!(Source::MicrosoftDirect.session_status(Lang::En,k,false).contains("Debian"));assert_eq!(session_filter("Debian",Lang::En,k,false),vec![Source::MicrosoftDirect]);assert_eq!(session_filter("",Lang::Ru,k,false),SOURCES);}
 #[test]fn all_source_cards_fit_and_filter_compacts_without_overlap(){let rects:Vec<_>=(0..SOURCES.len()).map(|i|card_rect(i).unwrap()).collect();assert!(rects.iter().all(|r|r.x>0&&r.x+r.w<DIALOG_W&&r.y+r.h<SUMMARY_Y));assert!(rects.windows(2).all(|r|r[0].y+r[0].h<r[1].y));assert!(SUMMARY_Y+12<LINK_Y&&LINK_Y+15<DIALOG_H&&CLOSE_Y+19<DIALOG_H);assert!(card_rect(SOURCES.len()).is_none());for n in 1..=SOURCES.len(){let last=card_rect(n-1).unwrap();assert!(last.y+last.h<SUMMARY_Y);}}
 #[test]fn bilingual_filter_and_empty_query(){let k=MediaKey::RetailWin10RuX64;for l in [Lang::Ru,Lang::En]{assert_eq!(filtered("",l,k),SOURCES);assert_eq!(filtered("FiDo",l,k),vec![Source::FidoReference]);assert_eq!(filtered("локальный",l,k),vec![Source::LocalIso]);assert_eq!(filtered("Creation Tool",l,k),vec![Source::CreationTool]);assert!(filtered("https://unknown.example/iso",l,k).is_empty());assert!(filtered(&"x".repeat(513),l,k).is_empty());}}
}
