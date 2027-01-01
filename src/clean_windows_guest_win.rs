//! Native adapter for the gated clean hyper-v management CLI.
//! No elevation or unknown process launch. The only executable backend is
//! Microsoft-signed Windows PowerShell under the native System32 directory.
use odium_fileguard::{av,clean_windows_guest as guest,paths,windows_guest_plan::MediaKey};
use std::{ffi::{OsString,OsStr},fs::File,io::{self,Read,Write},path::{Path,PathBuf},
 os::windows::process::CommandExt,process::{Command,Stdio},time::{Duration,Instant}};
use windows_sys::Win32::System::{SystemInformation::GetSystemDirectoryW,Threading::CREATE_NO_WINDOW};

fn system32()->io::Result<PathBuf>{
 let mut buf=[0u16;32768];let n=unsafe{GetSystemDirectoryW(buf.as_mut_ptr(),buf.len()as u32)}as usize;
 if n==0||n>=buf.len(){return Err(io::Error::other("Native System32 unavailable"))}
 let path=PathBuf::from(String::from_utf16(&buf[..n]).map_err(io::Error::other)?);
 if path.file_name().and_then(OsStr::to_str).is_none_or(|x|!x.eq_ignore_ascii_case("System32")){return Err(io::Error::other("Unexpected native system path"))}
 Ok(path)
}
fn verified_microsoft_file(path:&Path)->io::Result<File>{
 let file=paths::open_local_file(path)?;
 if !av::scanner_executable_header(&file)?||!crate::platform::publisher_trusted(path,&file,av::Publisher::Microsoft){
 return Err(io::Error::other("Microsoft executable trust unconfirmed"))
 }
 Ok(file)
}
fn drain_bounded<R:Read>(mut stream:R,max:usize)->io::Result<(Vec<u8>,bool)>{
 let mut out=Vec::new();let mut buf=[0u8;4096];let mut exceeded=false;
 loop{let n=stream.read(&mut buf)?;if n==0{return Ok((out,exceeded))}
 let take=n.min(max.saturating_sub(out.len()));out.extend_from_slice(&buf[..take]);exceeded|=take<n;
 }
}
fn run_backend(req:&guest::Request)->io::Result<guest::Observation>{
 let sys=system32()?;let windows=sys.parent().ok_or_else(||io::Error::other("Native Windows folder unavailable"))?;
 let _system_guard=paths::guard_directory(&sys)?;
 let exe=sys.join("WindowsPowerShell").join("v1.0").join("powershell.exe");
 let _exe_guard=paths::guard_directory(exe.parent().unwrap())?;
 let _ps=verified_microsoft_file(&exe)?;
 let _console=if req.action==guest::Action::Console{Some(verified_microsoft_file(&sys.join("vmconnect.exe"))?)}else{None};
 // The selected ISO is read as raw data only. The fixed backend then checks
 // its exact reviewed Microsoft hash and copies into a new administrator-only
 // guest directory. Never execute a path from this argument.
 let _source=match &req.source_iso{Some(path)=>{
 let f=paths::open_local_file(path)?;
 if guest::required_free_bytes(f.metadata()?.len()).is_none(){return Ok(guest::Observation::blocked(req.action,"iso_size_out_of_bounds"))}
 Some(f)
 },None=>None};
 let consent=match req.action{guest::Action::Check=>"",guest::Action::Create=>guest::LICENSE_CONSENT,
 guest::Action::Start|guest::Action::Console=>guest::CLEAN_CONSENT,guest::Action::Eject=>guest::EJECT_CONSENT,
 guest::Action::Poweroff=>guest::OFF_CONSENT};
 let language=match req.media {
 Some(MediaKey::Retail26H2RuX64)=>"ru-RU",Some(MediaKey::Retail26H2EnUsX64)=>"en-US",
 Some(MediaKey::Retail26H2EnInternationalX64)=>"en-International",None=>"",
 _=>return Ok(guest::Observation::blocked(req.action,"unreviewed_official_media"))};
 // User-provided values are data in a narrowed child environment, not script
 // text, executable arguments or commands. No profiles/ExecutionPolicy bypass.
 let mut cmd=Command::new(&exe);
 cmd.args(["-NoLogo","-NoProfile","-NonInteractive","-Command",guest::BACKEND_SCRIPT])
 .env_clear()
 .env("SystemRoot",windows).env("WINDIR",windows).env("PATH",&sys)
 .env("PSModulePath",sys.join("WindowsPowerShell").join("v1.0").join("Modules"))
 .env("TEMP",windows.join("Temp")).env("TMP",windows.join("Temp"))
 .env("FRACTURE_GUEST_ACTION",req.action.name())
 .env("FRACTURE_GUEST_VOLUME",req.volume.to_string())
 .env("FRACTURE_GUEST_CONSENT",consent)
 .env("FRACTURE_GUEST_LANGUAGE",language)
 .env("FRACTURE_GUEST_ISO",req.source_iso.as_ref().map(|x|x.as_os_str()).unwrap_or(OsStr::new("")))
 .current_dir(&sys).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
 .creation_flags(CREATE_NO_WINDOW);
 let mut child=cmd.spawn()?;
 let out=child.stdout.take().ok_or_else(||io::Error::other("Missing backend output"))?;
 let err=child.stderr.take().ok_or_else(||io::Error::other("Missing backend error output"))?;
 // Bounded capture, including failure paths; unbounded output never becomes a
 // fake success. Detached readers cannot block the caller if pipe inherited.
 let (send_out,receive_out)=std::sync::mpsc::channel();
 let (send_err,receive_err)=std::sync::mpsc::channel();
 std::thread::spawn(move||{let _=send_out.send(drain_bounded(out,4096));});
 std::thread::spawn(move||{let _=send_err.send(drain_bounded(err,4096));});
 let allowed=match req.action{guest::Action::Create=>45*60,guest::Action::Check|guest::Action::Start|guest::Action::Console|guest::Action::Eject=>10*60,guest::Action::Poweroff=>120};
 let deadline=Instant::now()+Duration::from_secs(allowed);
 let code=loop{match child.try_wait(){
 Ok(Some(status))=>break status.code(),Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(150)),
 _=>{let _=child.kill();return Ok(guest::Observation::blocked(req.action,"backend_timed_out_or_unknown_manual_review"))}
 }};
 let (stdout,too_much)=receive_out.recv_timeout(Duration::from_secs(3)).map_err(io::Error::other)??;
 let (stderr,too_much_err)=receive_err.recv_timeout(Duration::from_secs(3)).map_err(io::Error::other)??;
 if too_much||too_much_err||!stderr.is_empty(){return Ok(guest::Observation::blocked(req.action,"unexpected_backend_output_manual_review"))}
 let bytes=stdout.strip_prefix(&[0xef,0xbb,0xbf]).unwrap_or(&stdout);
 let report=match guest::decode_report(bytes,req.action){Ok(report)=>report,Err(_)=>return Ok(guest::Observation::blocked(req.action,"invalid_backend_report_manual_review"))};
 if (report.ok&&code!=Some(0))||(!report.ok&&code!=Some(3)){return Ok(guest::Observation::blocked(req.action,"backend_exit_mismatch_manual_review"))}
 Ok(report)
}
pub fn run(req:&guest::Request)->guest::Observation{
 match run_backend(req){Ok(o)=>o,Err(_)=>guest::Observation::blocked(req.action,"native_backend_unavailable_or_trust_unconfirmed_manual_review")}
}
// Reserve a new report before invoking anything that might mutate the owned
// guest. Existing files and reparse/non-local outputs are never overwritten.
pub fn cli(args:&[OsString])->io::Result<bool>{
 let req=guest::parse(args)?;let mut f=paths::create_local_file(&req.report)?;
 // A failed/crashed native operation leaves explicit incomplete evidence.
 let initial=guest::Observation::blocked(req.action,"request_incomplete_manual_review");
 let initial=serde_json::to_vec(&initial).map_err(io::Error::other)?;
 f.write_all(&initial)?;f.sync_all()?;
 let report=run(&req);let bytes=serde_json::to_vec_pretty(&report).map_err(io::Error::other)?;
 // Only the file created above, opened for writing under Windows guards.
 // No reopening by path; a crash during overwrite is not a successful JSON result.
 use std::io::{Seek,SeekFrom};
 f.seek(SeekFrom::Start(0))?;f.write_all(&bytes)?;f.set_len(bytes.len()as u64)?;f.sync_all()?;
 Ok(report.ok)
}
