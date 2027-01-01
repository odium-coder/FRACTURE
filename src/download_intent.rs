//! Optional immutable handoff record for an official data-only acquisition.
//! This is not a downloader. It contains no transient direct link, command,
//! credentials or path. A future worker must consume the one-shot UI approval,
//! re-evaluate on selection/destination/cancel/expiry change, enforce HTTPS
//! official source, exact byte count, whole SHA and publish only verified bytes.
use super::windows_guest_plan::{assess_guest,Consent,GuestPlan,HostEvidence,IsolationEvidence,LicenseEvidence,MediaEvidence,MediaReference};
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct DataOnlyDownloadIntent {
 pub reference:MediaReference,
 pub exact_bytes:u64,
 pub data_slot:String,
 pub expires_unix:u64,
}
pub fn plan_official_download(h:&HostEvidence,m:&MediaEvidence,l:&LicenseEvidence,
 p:&GuestPlan,c:&Consent,now_unix:u64)->Option<DataOnlyDownloadIntent>{
 let a=assess_guest(h,m,l,p,c,&IsolationEvidence::default(),now_unix);
 if !a.may_stage_official_media{return None;}
 let approved=c.acquire.as_ref()?;
 Some(DataOnlyDownloadIntent{reference:a.media_reference?,exact_bytes:m.selection.exact_bytes?,
 data_slot:approved.data_slot.clone(),expires_unix:m.selection.expires_unix?.min(approved.valid_until_unix)})
}
