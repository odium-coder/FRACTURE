#!/usr/bin/env python3
"""Execute pure policy wiring extracted from actual Win32 UI with a real
freshly built Linux odium_fileguard rlib. No Windows API or guest is started.
Usage: python scripts/verify-windows-readiness-ui.py <debug library rlib>
"""
from pathlib import Path
import os, subprocess, sys, tempfile
root=Path(__file__).resolve().parents[1]
source=(root/'src/win.rs').read_text()
def sec(a,b):
    i=source.index(a);return source[i:source.index(b,i+len(a))]
state=sec('#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]\nenum LabCheckState','#[derive(Clone, Copy, Debug, PartialEq, Eq)]\nenum LabNotice')
policy=sec('// A completed *read-only* probe','fn lab_card_text(')
test=sec('    #[test]\n    fn windows_guest_policy_in_ui_is_measured_and_fail_closed','    #[test]\n    fn inert_protocol_report')
if len(sys.argv)!=2:raise SystemExit(__doc__)
lib=Path(sys.argv[1]).resolve()
if not lib.is_file() or lib.suffix!='.rlib':raise SystemExit("pass the just-built real debug rlib")
code='#![allow(dead_code)]\nuse odium_fileguard::{lab::{self,HostEvidence},locale::Lang,windows_guest_plan as wgp,readiness_text,lab_host_bridge};\n'+state+policy+test
code+='''
#[test]
fn ui_wiring_does_not_promote_benign_host_probe_to_guest_readiness(){
 let e=HostEvidence{slat_reported:true,firmware_virtualization_reported:true,
   hyper_v_service:lab::HyperVService::Running,whp:lab::Whp::HypervisorReported,
   native_architecture:lab::NativeArchitecture::X64,elapsed_ms:1};
 for l in [Lang::En,Lang::Ru] {
   let p=windows_guest_assessment(LabCheckState::Completed,Some(e));
   assert!(!p.may_request_clean_install && !p.may_stage_official_media && !p.malware_execution_enabled);
   assert!(p.host_blockers.contains(&wgp::Blocker::SupportedBackendUnverified));
   assert!(p.media_blockers.contains(&wgp::Blocker::LicenseUnavailable));
   let text=windows_guest_policy_text(l,LabCheckState::Completed,Some(e));
   assert!(text.contains(wgp::MS_HYPERV_GUIDE));
   assert!(text.contains(wgp::MS_ISO_LANDING));
   assert!(text.contains(l.t("Запуск Windows недоступен", "Windows launch unavailable")));
 }
}
'''
with tempfile.TemporaryDirectory() as d:
    f=Path(d)/'readiness-ui.rs';f.write_text(code)
    out=Path(d)/'readiness-ui'
    dirs={lib.parent, lib.parent/'deps', root/'target/debug/deps'}
    dirs.update((lib.parent/'build').glob('*/*/out'))
    dirs.update((root/'target/debug/build').glob('*/*/out'))
    args=[a for p in sorted(dirs) if p.is_dir() for a in ('-L',f'dependency={p}')]
    subprocess.run([os.getenv('RUSTC','rustc'),'--edition','2024','--test',str(f),
        '--extern',f'odium_fileguard={lib}',*args,'-o',str(out)],check=True)
    subprocess.run([str(out)],check=True)
