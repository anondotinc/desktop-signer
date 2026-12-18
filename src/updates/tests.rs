use super::*;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};

struct Publisher(Ed25519KeyPair);

impl Publisher {
    fn new() -> Self {
        let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self(Ed25519KeyPair::from_pkcs8(bytes.as_ref()).unwrap())
    }

    fn key(&self) -> &[u8; 32] {
        self.0.public_key().as_ref().try_into().unwrap()
    }

    fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&Envelope {
            payload: BASE64.encode(msg),
            signature: BASE64.encode(self.0.sign(msg).as_ref()),
        })
        .unwrap()
    }

    fn sign(&self, feed: &Feed) -> Vec<u8> {
        self.sign_raw(&serde_json::to_vec(feed).unwrap())
    }

    fn check(&self, feed: &Feed) -> Result<Option<Release>> {
        verify_with(&self.sign(feed), self.key(), "1.2.3", MAC)
    }
}

fn candidate(version: &str) -> Feed {
    Feed {
        schema: SCHEMA.to_string(),
        version: version.to_string(),
        commit: "12".repeat(20),
        published: "2028-02-29".to_string(),
        highlights: vec![
            "Review and compare payments.".into(),
            r#"Compare "one", 'two', A/B & C\D <3."#.into(),
        ],
        assets: TARGETS.map(|suffix| Asset {
            name: format!("anon-desktop-signer-v{version}-{suffix}"),
            size: suffix.len() as u64,
            sha256: hex::encode(Sha256::digest(suffix.as_bytes())),
        }),
    }
}

#[test]
fn accepts_all_targets_and_only_offers_newer_versions() {
    let p = Publisher::new();
    let mut feed = candidate("1.10.0");
    feed.assets.reverse();
    let signed = p.sign(&feed);
    for target in TARGETS {
        let release = verify_with(&signed, p.key(), "1.9.99", target)
            .unwrap()
            .unwrap();
        assert_eq!(release.version, "1.10.0");
        assert_eq!(release.published, "2028-02-29");
        assert_eq!(release.notes, feed.highlights);
        assert_eq!(release.size, target.len() as u64);
        assert_eq!(release.sha256, hex::encode(Sha256::digest(target)));
        assert_eq!(release.url,format!("https://downloads.anon.inc/desktop-signer/v1.10.0/anon-desktop-signer-v1.10.0-{target}"));
    }
    assert_eq!(verify_with(&signed, p.key(), "1.10.0", MAC), Ok(None));
    assert!(verify_with(&signed, p.key(), "1.10.1", MAC).is_err());
    assert!(verify_with(&signed, p.key(), "1.0.1", "unknown").is_err());
    for version in [
        "0001.2.3",
        "1.2",
        "v1.2.3",
        "1.2.3.4",
        "1.2.3-beta",
        "1.2.3+build",
        "65536.0.0",
        "2.+1.0",
        "1.2.3/path",
    ] {
        assert_eq!(p.check(&candidate(version)), Err(INVALID));
    }
    assert_eq!(exact_version("65535.65535.65535"), Ok([65535; 3]));
}

#[test]
fn requires_exact_bytes_and_pinned_signature_before_display() {
    let p = Publisher::new();
    let msg = serde_json::to_vec(&candidate("2.0.0")).unwrap();
    let signed = p.sign_raw(&msg);
    assert_eq!(verify(&signed), Err(UNTRUSTED));
    assert_eq!(
        verify_with(&signed, Publisher::new().key(), "1.0.0", MAC),
        Err(UNTRUSTED)
    );
    let mut envelope: Envelope = serde_json::from_slice(&signed).unwrap();
    envelope.payload = BASE64.encode(&serde_json::to_vec(&candidate("3.0.0")).unwrap());
    let check = |s: &[u8]| verify_with(s, p.key(), "1.0.0", MAC);
    assert_eq!(
        check(&serde_json::to_vec(&envelope).unwrap()),
        Err(UNTRUSTED)
    );
    envelope.signature.pop();
    assert_eq!(check(&serde_json::to_vec(&envelope).unwrap()), Err(INVALID));
    let mut trailing = signed.clone();
    trailing.push(b'\n');
    assert_eq!(check(&trailing), Err(INVALID));
    let mut changed = String::from_utf8(msg).unwrap();
    changed.insert_str(1, r#""version":"2.0.0","#);
    assert_eq!(check(&p.sign_raw(changed.as_bytes())), Err(INVALID));
    for extra in [
        r#""url":"https://example.org/""#,
        r#""executable":"unknown""#,
    ] {
        let mut text = String::from_utf8(serde_json::to_vec(&candidate("3.0.0")).unwrap()).unwrap();
        text.insert_str(1, &format!("{extra},"));
        assert_eq!(check(&p.sign_raw(text.as_bytes())), Err(INVALID));
    }
    assert_eq!(check(&vec![b' '; MAX_BYTES + 1]), Err(INVALID));
    assert_eq!(check(&p.sign_raw(b"[]")), Err(INVALID));
    assert_eq!(check(&p.sign_raw(b"\xff")), Err(INVALID));
}

#[test]
fn verifies_the_entire_release_even_when_current() {
    let p = Publisher::new();
    let edits: &[fn(&mut Feed)] = &[
        |f: &mut Feed| f.schema.push('2'),
        |f| f.commit = "0".repeat(40),
        |f| f.commit = "A".repeat(40),
        |f| f.published = "2026-02-29".into(),
        |f| f.published = "2025-01-01".into(),
        |f| f.published = "2029-1-1".into(),
        |f| f.published = "2026-01-99".into(),
        |f| f.highlights.clear(),
        |f| f.highlights = vec!["A".repeat(201)],
        |f| f.highlights = (0..9).map(|i| i.to_string()).collect(),
        |f| f.highlights[0] = "Details\nGet a download".into(),
        |f| f.highlights[0] = "\u{202e}changed".into(),
        |f| f.highlights[0] = " space".into(),
        |f| f.highlights[0] = f.highlights[1].clone(),
        |f| f.assets[1].size = 0,
        |f| f.assets[2].size = MAX_ARCHIVE + 1,
        |f| f.assets[2].sha256 = "a".repeat(63),
        |f| f.assets[1].sha256 = "0".repeat(64),
        |f| f.assets[2].name = f.assets[0].name.clone(),
        |f| f.assets[0].name.push_str("?x"),
    ];
    for edit in edits {
        let mut feed = candidate("1.2.3");
        edit(&mut feed);
        assert_eq!(p.check(&feed), Err(INVALID));
    }
}

#[test]
fn import_and_archive_checks_only_read_small_regular_files() {
    let p = Publisher::new();
    let feed = candidate("1.3.2");
    let release = p.check(&feed).unwrap().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("example");
    fs::write(&file, p.sign(&feed)).unwrap();
    assert_eq!(import(&file), Err(UNTRUSTED));
    fs::write(&file, vec![0; MAX_BYTES + 1]).unwrap();
    assert!(import(&file).is_err());
    assert!(import(dir.path()).is_err());
    fs::write(&file, MAC).unwrap();
    assert_eq!(verify_archive(&file, &release), Ok(()));
    assert_eq!(fs::read(&file).unwrap(), MAC.as_bytes());
    #[cfg(unix)]
    {
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(verify_archive(&link, &release).is_err());
        assert!(import(&link).is_err());
    }
    fs::write(&file, MAC.to_uppercase()).unwrap();
    assert_eq!(verify_archive(&file, &release), Err(MISMATCH));
    fs::write(&file, []).unwrap();
    assert_eq!(verify_archive(&file, &release), Err(MISMATCH));
    assert!(verify_archive(dir.path(), &release).is_err());
}
