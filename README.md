# FRACTURE 0.6.6 Preview 1 · Windows x64

Public development preview (numeric PE version 0.6.6.0). Use only for local static analysis and known-benign Debian sessions. No dynamic malware execution, no guest Internet, and no Windows guest installation are enabled. This is not a certified isolation boundary or full antivirus.

Build the public app with `cargo build --release --locked --target x86_64-pc-windows-gnu --features managed-update-native --bin odium-fileguard`. Do not enable the private QA or prototype flags for distributed builds.

The expanded threat catalog includes 281 exact SHA-256 entries. The public app includes the Windows 10 media selector and official ISO verification; Windows guest boot and installation are not enabled. The private native acceptance build separately demonstrated Debian WHPX, one-way 1 GiB benign import and GNU hello offline installation; these features remain gated in the public build while shutdown and fullscreen defects are fixed. The actual Windows Setup screen was observed in a separate optical test, not a completed Windows install.

The preview is unsigned. Do not bypass OS security warnings. An authenticated managed update requires the published signed manifest, signature and exact payload; this preview is supplied as manual installation/portable only until those assets pass acceptance. No OS image or third-party antivirus is bundled.


