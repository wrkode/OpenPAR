// SPDX-License-Identifier: Apache-2.0
//! Helper for the Linux guest of the discovery comparison. The initramfs of a
//! distribution's installation image has busybox, but not every tool that
//! tools/discover.sh needs. This program is installed in the guest under
//! three names, chosen by the name it is started as:
//!
//!   cksum [FILE]              POSIX cksum: CRC, length and the name
//!   od -An -v -tu1 [FILE]     bytes as unsigned decimals, 16 to a line
//!   openpar-export DIR        every file below DIR to stdout, as text
//!
//! The export format is one row per entry: `D PATH`, `L PATH TARGET`, or
//! `F PATH SIZE` followed by the content in base64 lines and an empty line.
//! tools/uefi/linux.py reads it back. Nothing else is supported, so a use that
//! discover.sh does not make fails loudly.
//!
//! Built with tools/uefi/linux.py: rustc for x86_64-unknown-linux-musl, linked
//! by rust-lld, statically. Never part of the workspace or of OpenPAR.
use std::io::{self, Read, Write};
use std::path::Path;
use std::{env, fs, process};

fn table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        let mut c = (i as u32) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 { c << 1 ^ 0x04c1_1db7 } else { c << 1 };
        }
        *slot = c;
    }
    t
}

fn cksum(data: &[u8]) -> u32 {
    let t = table();
    let mut length = data.len();
    let mut tail = vec![];
    while length > 0 {
        tail.push((length & 0xff) as u8);
        length >>= 8;
    }
    let step = |crc: u32, byte: &u8| crc << 8 ^ t[usize::from((crc >> 24) as u8 ^ byte)];
    !data.iter().chain(&tail).fold(0, step)
}

fn input(path: Option<&String>) -> io::Result<Vec<u8>> {
    let mut data = vec![];
    match path {
        Some(p) => data = fs::read(p)?,
        None => {
            io::stdin().read_to_end(&mut data)?;
        }
    }
    Ok(data)
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8], out: &mut impl Write) -> io::Result<()> {
    for line in data.chunks(57) {
        let mut text = Vec::with_capacity(80);
        for c in line.chunks(3) {
            let n = c.iter().enumerate().fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
            for i in 0..4 {
                text.push(if i <= c.len() { B64[(n >> (18 - 6 * i) & 63) as usize] } else { b'=' });
            }
        }
        text.push(b'\n');
        out.write_all(&text)?;
    }
    Ok(())
}

fn export(root: &Path, at: &Path, out: &mut impl Write) -> io::Result<()> {
    let mut names: Vec<_> = fs::read_dir(at)?.collect::<Result<_, _>>()?;
    names.sort_by_key(|e| e.file_name());
    for e in names {
        let path = e.path();
        let rel = path.strip_prefix(root).unwrap_or(&path).display().to_string();
        let kind = fs::symlink_metadata(&path)?.file_type();
        if kind.is_symlink() {
            writeln!(out, "L {rel} {}", fs::read_link(&path)?.display())?;
        } else if kind.is_dir() {
            writeln!(out, "D {rel}")?;
            export(root, &path, out)?;
        } else {
            let data = fs::read(&path)?;
            writeln!(out, "F {rel} {}", data.len())?;
            base64(&data, out)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

fn run() -> io::Result<i32> {
    let args: Vec<String> = env::args().collect();
    let name = Path::new(&args[0]).file_name().and_then(|n| n.to_str()).unwrap_or("");
    let out = &mut io::stdout().lock();
    match (name, &args[1..]) {
        ("cksum", rest) if rest.len() <= 1 => {
            let data = input(rest.first())?;
            match rest.first() {
                Some(f) => writeln!(out, "{} {} {f}", cksum(&data), data.len())?,
                None => writeln!(out, "{} {}", cksum(&data), data.len())?,
            }
        }
        ("od", [a, v, t, rest @ ..]) if a == "-An" && v == "-v" && t == "-tu1" && rest.len() <= 1 => {
            let data = input(rest.first())?;
            for line in data.chunks(16) {
                let row: String = line.iter().map(|b| format!(" {b:3}")).collect();
                writeln!(out, "{row}")?;
            }
        }
        ("openpar-export", [dir]) => {
            let root = Path::new(dir);
            let top = root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            writeln!(out, "D {top}")?;
            let parent = root.parent().unwrap_or(Path::new("/"));
            export(parent, root, out)?;
        }
        _ => {
            eprintln!("{name}: only the uses of tools/discover.sh are supported");
            return Ok(2);
        }
    }
    Ok(0)
}

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(e) => {
            eprintln!("{e}");
            process::exit(1);
        }
    }
}
