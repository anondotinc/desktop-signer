//! Embed the checked-in multi-size ICO in the Windows executable.
//! The MSVC linker accepts a .res file directly, including on cross builds.
use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    const ICON: &str = "assets/icon/AnonDesktopSigner.ico";
    println!("cargo:rerun-if-changed={ICON}");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return Ok(());
    }

    let out =
        PathBuf::from(env::var_os("OUT_DIR").expect("Cargo build directory")).join("icon.res");
    let ico = fs::read(ICON)?;
    assert_eq!(ico[..4], [0, 0, 1, 0], "Expected an ICO file");
    let count = u16::from_le_bytes([ico[4], ico[5]]);
    let mut group = ico[..6].to_vec();
    let mut res = Vec::new();
    resource(&mut res, 0, 0, &[]); // Required null header for a Win32 resource file.
    for id in 1..=count {
        let start = 6 + 16 * usize::from(id - 1);
        let entry = &ico[start..start + 16];
        let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        // RT_ICON. The group directory replaces file offsets with resource IDs.
        resource(&mut res, 3, id, &ico[offset..offset + len]);
        group.extend_from_slice(&entry[..12]);
        group.extend(id.to_le_bytes());
    }
    resource(&mut res, 14, 1, &group); // RT_GROUP_ICON
    fs::write(&out, res)?;
    println!(
        "cargo:rustc-link-arg-bin=anon-desktop-signer={}",
        out.display()
    );
    Ok(())
}

// Win32 RESOURCEHEADER with numeric type and name, neutral language and no
// timestamps. Both header and data must end on DWORD boundaries.
fn resource(res: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    res.extend((data.len() as u32).to_le_bytes());
    res.extend(32u32.to_le_bytes());
    let flags = if kind == 0 { 0 } else { 0x1030 };
    for word in [0xffff, kind, 0xffff, id, 0, 0, flags, 0, 0, 0, 0, 0] {
        res.extend(word.to_le_bytes());
    }
    res.extend_from_slice(data);
    res.resize(res.len().next_multiple_of(4), 0);
}
