//! Command line: read the inputs, build, write the artifacts. Error messages name files and rows,
//! never their contents.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use mcd_core::l1::manifest::Manifest;

use crate::{Config, User, build};

pub const USAGE: &str = "usage: mcd-builder --users FILE --oprf-seed FILE --signing-key FILE \
--epoch N --key-epoch N --api-endpoint URL --phone-metadata-version V --out DIR [--prev-manifest FILE]

--users is tab-separated: E164, hex public key (32 octets), generation. Seed and signing key
files hold 32 raw octets.";

#[derive(Debug, Default)]
struct Args {
    users: Option<PathBuf>,
    oprf_seed: Option<PathBuf>,
    signing_key: Option<PathBuf>,
    prev_manifest: Option<PathBuf>,
    out: Option<PathBuf>,
    epoch: Option<u64>,
    key_epoch: Option<u32>,
    api_endpoint: Option<String>,
    phone_metadata_version: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let num = |what: &str| {
            v.parse::<u64>()
                .map_err(|_| format!("{what} is not a number"))
        };
        match flag.as_str() {
            "--users" => a.users = Some(v.into()),
            "--oprf-seed" => a.oprf_seed = Some(v.into()),
            "--signing-key" => a.signing_key = Some(v.into()),
            "--prev-manifest" => a.prev_manifest = Some(v.into()),
            "--out" => a.out = Some(v.into()),
            "--epoch" => a.epoch = Some(num("--epoch")?),
            "--key-epoch" => {
                a.key_epoch = Some(
                    u32::try_from(num("--key-epoch")?).map_err(|_| "--key-epoch exceeds u32")?,
                )
            }
            "--api-endpoint" => a.api_endpoint = Some(v.clone()),
            "--phone-metadata-version" => a.phone_metadata_version = Some(v.clone()),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(a)
}

pub(crate) fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// Parses the tab-separated user table. Blank lines and lines starting with `#` are skipped.
pub fn parse_user_table(text: &str) -> Result<Vec<User>, String> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|(i, line)| {
            let bad = || {
                format!(
                    "users line {}: expected E164<TAB>hex pubkey<TAB>generation",
                    i + 1
                )
            };
            let mut f = line.split('\t');
            let (Some(e164), Some(pk), Some(generation), None) =
                (f.next(), f.next(), f.next(), f.next())
            else {
                return Err(bad());
            };
            Ok(User {
                e164: e164.to_owned(),
                pubkey: hex32(pk).ok_or_else(bad)?,
                generation: generation.parse().map_err(|_| bad())?,
            })
        })
        .collect()
}

fn read32(path: &Path, what: &str) -> Result<[u8; 32], String> {
    std::fs::read(path)
        .map_err(|e| format!("{what} {}: {e}", path.display()))?
        .try_into()
        .map_err(|_| format!("{what} {} must hold exactly 32 octets", path.display()))
}

/// Runs a build and returns a one-line summary that carries no secret or user data.
pub fn run<R: rand_core::RngCore + rand_core::CryptoRng>(
    args: &[String],
    rng: &mut R,
) -> Result<String, String> {
    fn need<T>(o: Option<T>, flag: &str) -> Result<T, String> {
        o.ok_or_else(|| format!("missing {flag}\n\n{USAGE}"))
    }
    let a = parse_args(args)?;
    let users_path: PathBuf = need(a.users, "--users")?;
    let seed = read32(&need(a.oprf_seed, "--oprf-seed")?, "OPRF seed")?;
    let signing_key = SigningKey::from_bytes(&read32(
        &need(a.signing_key, "--signing-key")?,
        "signing key",
    )?);
    let out: PathBuf = need(a.out, "--out")?;
    let epoch = need(a.epoch, "--epoch")?;

    let prev_manifest_hash = match a.prev_manifest {
        None => [0u8; 32],
        Some(p) => {
            let bytes =
                std::fs::read(&p).map_err(|e| format!("previous manifest {}: {e}", p.display()))?;
            let prev = Manifest::verify(&bytes, &signing_key.verifying_key())
                .map_err(|e| format!("previous manifest: {e}"))?;
            if epoch <= prev.epoch {
                return Err(format!(
                    "--epoch must exceed the previous manifest's epoch {}",
                    prev.epoch
                ));
            }
            prev.body_hash().map_err(|e| e.to_string())?
        }
    };
    let mut cfg = Config::new(epoch, prev_manifest_hash, need(a.key_epoch, "--key-epoch")?);
    cfg.api_endpoint = need(a.api_endpoint, "--api-endpoint")?;
    cfg.phone_metadata_version = need(
        a.phone_metadata_version.filter(|v| !v.trim().is_empty()),
        "--phone-metadata-version",
    )?;

    let text = std::fs::read_to_string(&users_path)
        .map_err(|e| format!("users {}: {e}", users_path.display()))?;
    let users = parse_user_table(&text)?;
    if out.exists() {
        return Err(format!("--out {} already exists", out.display()));
    }
    let art = build(&users, &seed, &signing_key, &cfg, rng).map_err(|e| e.to_string())?;

    // A fresh directory per build: never overwrite a published snapshot's partitions in place.
    // create_dir also fails if the path appeared while building.
    std::fs::create_dir(&out).map_err(|e| format!("--out {}: {e}", out.display()))?;
    let write = |name: String, bytes: &[u8]| {
        std::fs::write(out.join(&name), bytes).map_err(|e| format!("{name}: {e}"))
    };
    for (i, p) in art.filter_partitions.iter().enumerate() {
        write(format!("filter-{i:04}.bin"), p)?;
    }
    for (i, p) in art.key_table_partitions.iter().enumerate() {
        write(format!("key-table-{i:04}.bin"), p)?;
    }
    write("manifest.bin".into(), &art.manifest)?;
    Ok(format!(
        "epoch {epoch}: {} users, 2^{} buckets, load {:.3}, {} filter and {} key-table partitions",
        art.stats.users,
        art.stats.log2_m,
        art.stats.load(),
        art.filter_partitions.len(),
        art.key_table_partitions.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    // A valid ristretto255 encoding: the basepoint.
    const BASEPOINT: &str = "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76";

    #[test]
    fn test_parse_user_table() {
        let t = format!("# header\n\n+15550001111\t{BASEPOINT}\t3\n");
        let u = parse_user_table(&t).unwrap();
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].generation, 3);
        for bad in [
            "+1\tzz\t1",
            "+1\t00\t1",
            &format!("+1\t{BASEPOINT}"),
            &format!("+1\t{BASEPOINT}\tx"),
            &format!("+1\t{BASEPOINT}\t1\textra"),
        ] {
            let e = parse_user_table(bad).unwrap_err();
            assert!(e.starts_with("users line 1"), "{e}");
        }
    }

    #[test]
    fn test_parse_args_errors() {
        assert!(parse_args(&s(&["--epoch"])).is_err());
        assert!(parse_args(&s(&["--epoch", "x"])).is_err());
        assert!(parse_args(&s(&["--key-epoch", "4294967296"])).is_err());
        assert!(parse_args(&s(&["--nope", "1"])).is_err());
        assert!(
            run(&s(&[]), &mut OsRng)
                .unwrap_err()
                .starts_with("missing --users")
        );
    }

    #[test]
    fn test_run_builds_then_chains() {
        let dir = std::env::temp_dir().join(format!("mcd-builder-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        std::fs::write(p("users.tsv"), format!("+15550001111\t{BASEPOINT}\t0\n")).unwrap();
        std::fs::write(p("seed"), [1u8; 32]).unwrap();
        std::fs::write(p("sk"), [2u8; 32]).unwrap();
        std::fs::write(p("short"), [2u8; 31]).unwrap();
        let base = |epoch: &str, out: &str| {
            s(&[
                "--users",
                &p("users.tsv"),
                "--oprf-seed",
                &p("seed"),
                "--signing-key",
                &p("sk"),
                "--epoch",
                epoch,
                "--key-epoch",
                "0",
                "--api-endpoint",
                "https://l1.example.test",
                "--phone-metadata-version",
                "9.0.43",
                "--out",
                &p(out),
            ])
        };
        let summary = run(&base("1", "e1"), &mut OsRng).unwrap();
        assert!(summary.starts_with("epoch 1: 1 users"), "{summary}");
        assert!(dir.join("e1/manifest.bin").exists() && dir.join("e1/key-table-0000.bin").exists());

        let mut chained = base("2", "e2");
        chained.extend(s(&["--prev-manifest", &p("e1/manifest.bin")]));
        run(&chained, &mut OsRng).unwrap();
        let vk = SigningKey::from_bytes(&[2u8; 32]).verifying_key();
        let m1 =
            Manifest::verify(&std::fs::read(dir.join("e1/manifest.bin")).unwrap(), &vk).unwrap();
        let m2 =
            Manifest::verify(&std::fs::read(dir.join("e2/manifest.bin")).unwrap(), &vk).unwrap();
        m2.check_successor_of(&m1).unwrap();

        let before = std::fs::read(dir.join("e1/filter-0000.bin")).unwrap();
        assert!(
            run(&base("3", "e1"), &mut OsRng)
                .unwrap_err()
                .contains("already exists")
        );
        assert_eq!(
            std::fs::read(dir.join("e1/filter-0000.bin")).unwrap(),
            before
        );

        let mut stale = base("1", "e3");
        stale.extend(s(&["--prev-manifest", &p("e1/manifest.bin")]));
        assert!(run(&stale, &mut OsRng).unwrap_err().contains("must exceed"));
        let mut blank_version = base("1", "e5");
        blank_version[13] = " ".into();
        assert!(
            run(&blank_version, &mut OsRng)
                .unwrap_err()
                .starts_with("missing --phone-metadata-version")
        );
        assert!(!dir.join("e5").exists());
        let mut short_key = base("1", "e4");
        short_key[5] = p("short");
        assert!(
            run(&short_key, &mut OsRng)
                .unwrap_err()
                .contains("exactly 32 octets")
        );
        std::fs::write(p("users.tsv"), "15550001111\tab\t0\n").unwrap();
        assert!(run(&base("1", "e5"), &mut OsRng).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
