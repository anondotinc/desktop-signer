//! Test-only CPU rendering of the real egui draw list. No OS windows, network,
//! human keys or platform dialogs. Rebuild with the ignored render_screens test.
mod activity;
mod review_tests;
use super::*;
use egui::{epaint::Primitive, pos2, vec2, ImageData, Pos2, Rect, RichText as Text, Vec2};
use serde_json::{json, Value};
use std::{collections::HashMap, fs, path::Path};

pub(super) const CLOCK: u64 = 1_800_000_000;
const PHONE: &str = "Connect a phone over Wi-Fi";
const TOKEN: &str = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
const TO: &str = "0x8e7b94f6378d483af5a071c85921dcceb524f06c";

fn app() -> App {
    let phrase = Zeroizing::new(bip39::Mnemonic::from_entropy(&[0; 16]).unwrap().to_string());
    let (w, _) = vault::seal(
        Import::Phrase {
            words: &phrase,
            passphrase: "",
            index: 1,
        },
        "synthetic test vault",
    )
    .unwrap();
    App {
        screen: Screen::Ready(Box::new(w), None),
        path: Some("Personal.anonvault".into()),
        ..Default::default()
    }
}
const EXAMPLES: &[&str] = &[
    "dual-delegation",
    "legacy-delegation",
    "sponsored-bundle",
    "related-bundle",
    "stealth",
    "gas",
    "gas-send",
    "cross-network",
    "nft-receipt",
    "gas-delegation",
    "stealth-delegation",
    "stealth-bundle",
    "estimate-bundle",
    "stealth-fee",
    "message",
    "operator-grant",
    "operator-revoke",
    "unlisted-transfer",
    "unlisted-approval",
    "unlimited",
    "approval-batch",
    "side-a",
    "side-b",
    "maker",
    "taker",
    "shield",
    "self",
    "shield-fee",
    "gateway-withdrawal",
    "gateway-split",
    "unwrapped",
    "aggregate",
    "gateway",
    "transact",
    "direct",
    "delegation",
    "removal",
    "multicall",
    "type4",
    "fee",
    "execute",
    "scheduled-private",
    "scheduled-public",
    "send",
    "approval",
    "private",
    "unshield",
    "wrap",
    "details",
    "view",
    "sign-in",
    "account",
    "groups",
    "blocked",
    "revoke",
    "unknown",
    "native",
    "unwrap",
];

fn fixture(group: &str, name: &str) -> Value {
    let path = Path::new("tests/fixtures")
        .join(group)
        .join(format!("{name}.json"));
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

pub(super) fn sample(name: &str) -> App {
    client_sample(name, None)
}
pub(super) fn client_request(name: &str, source: Option<&str>) -> (App, Vec<u8>) {
    let app = app();
    let Screen::Ready(w, _) = &app.screen else {
        unreachable!()
    };
    let mut tx = json!({"account":w.address(),"chainId":1,"nonce":"13","maxPriorityFeePerGas":"1500000000",
        "maxFeePerGas":"18000000000","gasLimit":"65000","to":TOKEN,"value":"0","data":"0x"});
    let mut method = "anon_signTransaction";
    let mut client = "extension";
    // Public P-256 generator for a synthetic sign-in / export recipient.
    let device_key = concat!(
        "0x04",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    );
    match name {
        "stealth" | "gas" | "gas-send" | "stealth-fee" => {
            tx = fixture("device", name);
            if name == "stealth" {
                tx["device"] = fixture("bundles", "stealth-delegation")["device"].clone();
            }
            method = match name {
                "gas-send" => "anon_signTransaction",
                "stealth-fee" => "anon_signPrivate",
                _ => "anon_requestAccount",
            };
        }
        "operator-grant" | "operator-revoke" | "unlisted-transfer" | "unlisted-approval"
        | "unlimited" | "approval-batch" => {
            tx = fixture("extra", name);
            if name == "approval-batch" {
                method = "anon_signBundle";
            }
        }
        "message" | "long-message" => {
            method = "anon_signMessage";
            let text = if name == "long-message" {
                "x".repeat(1024)
            } else {
                "Confirm this wallet for the demo session.\nNonce 969871".to_owned()
            };
            tx = json!({"account": w.address(), "message":text});
        }
        "cross-network" => {
            tx = fixture("device", "gas-send");
            tx["chainId"] = json!(8453);
        }
        "nft-receipt" => {
            tx = fixture("extra", "unlisted-approval");
            tx["to"] = json!("0x68c46f36d027671b434a81B3c496Fd1D749469cF");
        }
        "legacy-delegation" => {
            method = "anon_signAuthorization";
            tx = fixture("bundles", "stealth-delegation");
            tx["address"] = json!("0x2df3d82c06339387a4532c685daaf39a218cf56e");
        }
        "estimate-bundle" => {
            method = "anon_signBundle";
            tx = fixture("bundles", name);
        }
        "blocked" => {
            tx = fixture("bundles", "dual-delegation");
            tx["authorizationList"][1] = tx["authorizationList"][0].clone();
        }
        "shield" | "self" | "shield-fee" | "gateway" | "transact" | "direct" | "unwrapped"
        | "aggregate" => {
            tx = fixture("shields", name);
            tx["account"] = json!(w.address());
        }
        "side-a" | "side-b" | "maker" | "taker" => {
            client = "mobile";
            method = "anon_signPrivate";
            tx = fixture("swaps", name);
        }
        "gateway-withdrawal" | "gateway-split" | "gateway-paymaster" => {
            method = "anon_signPrivate";
            tx = fixture("gateway", name);
        }
        "scheduled-private" | "scheduled-public" => {
            method = "anon_signPrivate";
            tx = fixture("schedule", name.strip_prefix("scheduled-").unwrap());
        }
        "delegation" | "removal" | "multicall" | "execute" | "type4" | "fee"
        | "dual-delegation" | "sponsored-bundle" | "related-bundle" | "gas-delegation"
        | "stealth-delegation" | "stealth-bundle" => {
            tx = fixture("bundles", name);
            client = "web";
            method = match name {
                "delegation" | "removal" | "gas-delegation" | "stealth-delegation" => {
                    "anon_signAuthorization"
                }
                "multicall" | "execute" | "stealth-bundle" => "anon_signBundle",
                "fee" => {
                    tx["account"] = json!(w.private_address());
                    "anon_signPrivate"
                }
                _ => "anon_signTransaction",
            };
        }
        "account" => {
            method = "anon_requestAccount";
            tx = json!({});
        }
        "view" => {
            method = "anon_exportViewingKey";
            client = "web";
            tx = json!({"account":w.private_address(),"recipientPublicKey":device_key});
        }
        "setup" => {
            method = "anon_authorizeSetup";
            tx = json!({"account":w.address(),"devicePublicKey":device_key,
                "sessionPublicKey":concat!("0x04",
                  "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
                  "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"),
                "timestampMs":CLOCK*1000,"nonce":format!("0x{}", "12".repeat(16)),
                "username":format!("{}.anon.buzz","a".repeat(63)), "unlisted":true,
                "registerPasskey":false, "zkAddress": w.private_address()});
        }
        "sign-in" => {
            method = "anon_authorizeSignIn";
            tx = json!({"account":w.address(),"devicePublicKey":device_key, "timestampMs":CLOCK*1000});
        }
        "large" => {
            tx["data"] = json!(format!("0xa9059cbb{:0>64}{}", &TO[2..], "ff".repeat(32)));
        }
        "unknown" => {
            tx["to"] = json!(TO);
            tx["data"] = json!("0xdeadbeef");
        }
        "native" => {
            tx["to"] = json!(TO);
            tx["value"] = json!("250000000000000000");
            tx["gasLimit"] = json!("21000");
        }
        "unwrap" => {
            tx["to"] = json!("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2");
            tx["data"] = json!(format!("0x2e1a7d4d{:064x}", 250_000_000_000_000_000u64));
        }
        "wrap" => {
            tx["to"] = json!("0x4200000000000000000000000000000000000006");
            tx["chainId"] = json!(8453);
            tx["value"] = json!("250000000000000000");
            tx["data"] = json!("0xd0e30db0");
        }
        "private" | "payment" | "unshield" | "groups" => {
            method = "anon_signPrivate";
            client = "mobile";
            let token = format!("0x{}{}", "00".repeat(12), &TOKEN[2..]);
            let mut transfer = json!({
            "merkleRoot":format!("0x{}","01".repeat(32)), "nullifiers":[format!("0x{}","02".repeat(32))],
            "boundParams":{"treeNumber":3,"minGasPrice":"0x1","chainId":"0x1","unshield":0},
            "outputs":[
                {"kind":"broadcaster","tokenHash":token,"value":format!("0x{:x}",300_000),
                 "recipientMasterPublicKey":"0x0e51e149c6a4c05ae75fcd5118bd60817759a48571a3ac50cc16790e719ef55c",
                 "recipientViewingPublicKey":"0x1232fd0abd1e1033b10a4778691dcbf3b671265bc48b60d39fcc7c2f89474b4f"},
                {"kind":"change","tokenHash":token,"value":format!("0x{:x}",78_950_000)},
                {"kind":"transfer","tokenHash":token,"value":format!("0x{:x}",120_750_000),
                 "recipient0zk":"0zk1qyp2tljgv6rxep5399l0w0fk4ewmwg6c2wgapecksk6qphthxdzarrv7j6fe3z53l7jy2mg2gkqz95lcxg08wxnt5la9u0rmfyhwgdrgmcp7hpqjwzsl7guk8my"}
            ]});
            let unshield = json!({
                "merkleRoot":format!("0x{}","01".repeat(32)), "nullifiers":[format!("0x{}","03".repeat(32))],
                "boundParams":{"treeNumber":3,"minGasPrice":"0x1","chainId":"0x1","unshield":1},
                "outputs":[{"kind":"unshield","tokenHash":token,"value":format!("0x{:x}",50_000_000),"recipientAddress":TO}]});
            if name == "payment" {
                transfer["outputs"][0]["value"] = json!(format!("0x{:x}", 550_000));
                transfer["outputs"][1]["value"] = json!(format!("0x{:x}", 49_450_000));
                transfer["outputs"][2]["value"] = json!(format!("0x{:x}", 250_000_000));
            }
            let groups = match name {
                "private" | "payment" => vec![transfer],
                "unshield" => vec![unshield],
                _ => vec![transfer, unshield],
            };
            tx = json!({"account":w.private_address(),"requests":groups});
        }
        "send" | "approval" | "details" | "revoke" => {
            let (selector, amount) = match name {
                "approval" => ("095ea7b3", format!("{:064x}", 250_000_000)),
                "revoke" => ("095ea7b3", "00".repeat(32)),
                _ => ("a9059cbb", format!("{:064x}", 125_500_000)),
            };
            tx["data"] = Value::String(format!("0x{selector}{:0>64}{amount}", &TO[2..]));
        }
        _ => panic!("Unknown fixture"),
    }
    let client = source.unwrap_or(client);
    let request=serde_json::to_vec(&json!({"version":1,"id":"ab".repeat(16),"expiresAt":CLOCK+272,"client":client,"method":method,"params":[tx]})).unwrap();
    (app, request)
}
fn client_sample(name: &str, source: Option<&str>) -> App {
    let (mut app, request) = client_request(name, source);
    if name == "setup" {
        use aes_gcm::{
            aead::{Aead, Payload},
            Aes256Gcm, KeyInit,
        };
        let Screen::Ready(wallet, _) = app.screen else {
            unreachable!()
        };
        assert!(review(&wallet, &request, CLOCK).is_err());
        let pair = secure::Pairing::new(CLOCK).unwrap();
        let key = Zeroizing::new(
            hex::decode(pair.code().strip_prefix("anon-pair-v1:").unwrap()).unwrap(),
        );
        let iv = [1; 12];
        let cipher = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(
                (&iv).into(),
                Payload {
                    msg: &request,
                    aad: b"anon-transfer/v1/request",
                },
            )
            .unwrap();
        let text = format!(
            "anon-request-v1.{}.{}",
            hex::encode(iv),
            data_encoding::BASE64URL_NOPAD.encode(&cipher)
        );
        app.screen = Screen::Secure(wallet, pair, Zeroizing::new(String::new()));
        app.load_request(text.as_bytes(), CLOCK);
    } else {
        app.load_request(&request, CLOCK);
    }
    match &mut app.screen {
        Screen::Review(_, _, c) if !matches!(name, "blocked" | "unknown") => {
            c.checked = matches!(
                name,
                "send" | "private" | "side-a" | "gateway-withdrawal" | "self"
            )
        }
        Screen::Blocked(reason, Some(_)) if name == "blocked" => {
            assert!(reason.contains("only once"))
        }
        Screen::Blocked(_, Some(card)) if name == "unknown" => {
            assert!(card.rows.contains(&("Selector", "0xdeadbeef".into())))
        }
        Screen::Blocked(reason, _) => panic!("{name}: {reason}"),
        _ => panic!("Wrong screen for {name}"),
    }
    app
}

fn public_app() -> App {
    let (evm, _) = vault::seal(
        Import::PublicChainKey(&hex::encode([4u8; 32])),
        "synthetic test vault",
    )
    .unwrap();
    App {
        screen: Screen::Ready(Box::new(evm), None),
        path: Some("Public.anonvault".into()),
        ..Default::default()
    }
}

// First run and home screens. Sample values only: the words are not a valid
// phrase and the masked fields hold placeholder text.
fn home_states() -> Vec<(&'static str, App)> {
    const WORDS: &str = "example only not a real phrase these words cannot open any wallet \
        and are shown here for layout review never use them with funds";
    let setup = |mode, generated: &str, words: &str, password: &str| App {
        screen: Screen::Setup(Setup {
            mode,
            generated: Zeroizing::new(generated.into()),
            words: Zeroizing::new(words.into()),
            password: Zeroizing::new(password.into()),
            repeat: Zeroizing::new(password.into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let selected = || App {
        path: Some("Personal.anonvault".into()),
        ..Default::default()
    };
    let saved_vaults = App {
        screen: Screen::Setup(Setup {
            vaults: Some(Box::new(vaults::List {
                paths: ["Personal.anonvault", "Savings.anonvault", "Work.anonvault"]
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                ..Default::default()
            })),
            ..Default::default()
        }),
        ..Default::default()
    };
    let method = |mut app: App, choice| {
        app.dispatch(Event::Choice(choice)).unwrap();
        app
    };
    use unlock::Choice;
    let mut paused = method(selected(), Choice::Pin);
    if let Screen::Setup(s) = &mut paused.screen {
        s.retry_at = u64::MAX; // Display a fixed one-minute pause in specimens.
    }
    let mut failed = selected();
    failed.note = Some(("Wrong password or damaged vault.", Tone::Problem));
    let locked = App {
        note: Some(("Locked after inactivity.", Tone::Neutral)),
        ..Default::default()
    };
    let guide = |topic| App {
        about: Some(topic),
        ..Default::default()
    };
    let mut saved = app();
    saved.note = Some(("Vault saved. Check both addresses.", Tone::Positive));
    vec![
        ("unlock", App::default()),
        ("unlock-vaults", saved_vaults),
        ("unlock-selected", selected()),
        ("unlock-pin", method(selected(), Choice::Pin)),
        ("unlock-pin-wait", paused),
        ("unlock-device", method(selected(), Choice::Device)),
        ("unlock-enroll", method(selected(), Choice::Enroll)),
        ("unlock-remove", method(selected(), Choice::Remove)),
        ("unlock-copy", method(selected(), Choice::PinCopy)),
        (
            "new-wallet-pin",
            method(setup(Mode::CreatePassword, WORDS, WORDS, ""), Choice::Pin),
        ),
        (
            "new-wallet-device",
            method(
                setup(Mode::CreatePassword, WORDS, WORDS, ""),
                Choice::Device,
            ),
        ),
        ("unlock-failed", failed),
        ("unlock-locked", locked),
        ("new-wallet", setup(Mode::Create, "", "", "")),
        ("new-wallet-words", setup(Mode::Words, WORDS, "", "")),
        (
            "new-wallet-check",
            setup(Mode::Check, WORDS, "example only not", ""),
        ),
        (
            "new-wallet-password",
            setup(Mode::CreatePassword, WORDS, WORDS, ""),
        ),
        ("import-phrase", setup(Mode::Phrase, "", "", "")),
        ("import-account", setup(Mode::Account, "", WORDS, "")),
        (
            "import-phrase-password",
            setup(Mode::PhrasePassword, "", WORDS, "sample sample"),
        ),
        ("import-key", setup(Mode::Key, "", "", "")),
        (
            "import-key-password",
            setup(Mode::KeyPassword, "", "example only", ""),
        ),
        ("about", guide(about::Topic::Overview)),
        ("air-gap", guide(about::Topic::AirGap)),
        ("audit", guide(about::Topic::Audit)),
        ("updates", {
            let mut screen = App::default();
            screen
                .dispatch(Event::Updates(updates_ui::Action::Open))
                .unwrap();
            screen
        }),
        (
            "update-available",
            App {
                updates: updates_ui::View::example(),
                ..App::default()
            },
        ),
        ("ready-saved", saved),
        ("ready-evm", public_app()),
        ("ready-phone", app()),
    ]
}

fn assert_control_visible(out: &egui::FullOutput, label: &str, height: f32) {
    let visible = out.shapes.iter().any(|clipped| {
        let egui::Shape::Text(t) = &clipped.shape else {
            return false;
        };
        // A right-aligned galley starts to the left of its anchor. Measure
        // the painted rectangle so values in the right column count correctly.
        let bounds = t.galley.rect.translate(t.pos.to_vec2());
        let control = Rect::from_center_size(bounds.center(), vec2(bounds.width(), height));
        t.galley.job.text == label && clipped.clip_rect.contains_rect(control)
    });
    assert!(visible, "{label} is missing or clipped");
}

#[test]
fn minimum_window_shows_setup_and_request_choices() {
    for (mut screen, labels, height) in [
        (
            App::default(),
            ["New wallet", "Import phrase", "Import EVM key"],
            ui::SMALL,
        ),
        (
            app(),
            ["Open request file", "Paste request", "Secure transfer"],
            ui::CONTROL,
        ),
    ] {
        for scale in [1., 1.5, 2.] {
            let ctx = egui::Context::default();
            theme(&ctx);
            ctx.set_pixels_per_point(scale);
            let size = vec2(440., 500.);
            for i in 0..3 {
                frame(&mut screen, &ctx, size, i as f64);
            }
            let out = frame(&mut screen, &ctx, size, 3.);
            for label in labels {
                assert_control_visible(&out, label, height);
            }
        }
    }
}

fn saved_without_device() -> App {
    App {
        path: Some("Personal.anonvault".into()),
        screen: Screen::Setup(Setup {
            choice: unlock::Choice::Enroll,
            saved: true,
            ..Default::default()
        }),
        note: Some((
            "Unlock the Mac and open the lid, or connect a Touch ID keyboard. Then try again.",
            Tone::Problem,
        )),
        ..Default::default()
    }
}

#[test]
fn saved_vault_recovery_offers_password_and_a_separate_enrollment_retry() {
    for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
        for (label, expected) in [
            ("Use vault password", unlock::Choice::Password),
            ("Retry device setup", unlock::Choice::Enroll),
        ] {
            let mut app = saved_without_device();
            let ctx = egui::Context::default();
            theme(&ctx);
            let mut atlas = Atlas::default();
            for tick in 0..3 {
                let out = frame(&mut app, &ctx, size, tick as f64);
                atlas.apply(&out.textures_delta);
                if tick == 2 {
                    assert_control_visible(&out, "Use vault password", ui::CONTROL);
                }
            }
            press(&mut app, &ctx, size, &mut atlas, label, 3.);
            assert!(
                matches!(&app.screen,Screen::Setup(s) if !s.saved && s.choice==expected && s.password.is_empty() && s.pending.is_none())
            );
            assert!(app.path.is_some());
        }
    }
}

#[cfg(all(target_os = "macos", feature = "local-touch-id"))]
#[test]
#[ignore = "write synthetic local Touch ID setup screens without using any credentials"]
fn render_touch_id_guide() {
    let dir = Path::new("target/touch-id/guide");
    fs::create_dir_all(dir).unwrap();
    for (name, mut app) in home_states() {
        if matches!(
            name,
            "unlock-device" | "unlock-enroll" | "unlock-pin" | "new-wallet-pin" | "unlock-pin-wait"
        ) {
            render_to(&mut app, dir, name);
        }
    }
    render_to(&mut saved_without_device(), dir, "device-recovery");
}

#[test]
fn saved_vault_list_selects_switches_and_unlocks_with_explicit_input_at_every_size() {
    let dir = vaults::folder().unwrap();
    local_storage::ensure_directory(&dir).unwrap();
    let password = "synthetic vault password";
    let (wallet, data) =
        vault::seal(Import::PublicChainKey(&hex::encode([4; 32])), password).unwrap();
    for name in ["Personal.anonvault", "Savings.anonvault", "Work.anonvault"] {
        vault::write_new(&dir.join(name), &data).unwrap();
    }
    for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
        let mut app = App::default();
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut atlas = Atlas::default();
        for tick in 0..3 {
            let out = frame(&mut app, &ctx, size, tick as f64);
            atlas.apply(&out.textures_delta);
            if tick == 2 {
                assert_control_visible(&out, "Choose vault file", ui::SMALL);
                assert_control_visible(&out, "Personal.anonvault", ui::SMALL);
                assert_control_visible(&out, "Savings.anonvault", ui::SMALL);
                assert_control_visible(&out, "Work.anonvault", ui::SMALL);
            }
        }
        assert!(app.path.is_none());
        press(&mut app, &ctx, size, &mut atlas, "Personal.anonvault", 3.);
        assert_eq!(app.path, Some(dir.join("Personal.anonvault")));
        assert!(matches!(&app.screen, Screen::Setup(s) if s.is_blank()));
        press(&mut app, &ctx, size, &mut atlas, "Change file", 4.);
        assert!(app.path.is_none());
        press(&mut app, &ctx, size, &mut atlas, "Savings.anonvault", 5.);
        assert_eq!(app.path, Some(dir.join("Savings.anonvault")));
        for tick in 6..9 {
            frame(&mut app, &ctx, size, tick as f64);
        }
        let out = frame_with(
            &mut app,
            &ctx,
            size,
            9.,
            vec![egui::Event::Text(password.into())],
        );
        assert_control_visible(&out, "Savings.anonvault", ui::SMALL);
        assert_control_visible(&out, "Unlock vault", ui::CONTROL);
        assert!(matches!(&app.screen, Screen::Setup(s) if *s.password == password && !s.save_copy));
        press(&mut app, &ctx, size, &mut atlas, "Unlock vault", 10.);
        assert!(matches!(&app.screen, Screen::Ready(w, _) if w.address() == wallet.address()));
    }
}

#[test]
fn saved_vault_list_can_refresh_and_page_without_selecting_a_file() {
    let dir = vaults::folder().unwrap();
    let mut app = App::default();
    let ctx = egui::Context::default();
    theme(&ctx);
    let size = vec2(440., 500.);
    let mut atlas = Atlas::default();
    let out = frame(&mut app, &ctx, size, 0.);
    atlas.apply(&out.textures_delta);
    assert!(!dir.exists());
    local_storage::ensure_directory(&dir).unwrap();
    let (_, data) = vault::seal(
        Import::PublicChainKey(&hex::encode([4; 32])),
        "synthetic password",
    )
    .unwrap();
    for index in 1..=5 {
        vault::write_new(&dir.join(format!("Vault {index}.anonvault")), &data).unwrap();
    }
    frame_with(
        &mut app,
        &ctx,
        size,
        1.,
        vec![egui::Event::WindowFocused(true)],
    );
    press(&mut app, &ctx, size, &mut atlas, "Next", 2.);
    press(&mut app, &ctx, size, &mut atlas, "Next", 3.);
    let out = frame(&mut app, &ctx, size, 4.);
    assert_control_visible(&out, "Vault 5.anonvault", ui::SMALL);
    press(&mut app, &ctx, size, &mut atlas, "Previous", 5.);
    fs::remove_file(dir.join("Vault 1.anonvault")).unwrap();
    press(&mut app, &ctx, size, &mut atlas, "Refresh", 6.);
    assert!(matches!(&app.screen, Screen::Setup(s) if s.vaults.as_ref().unwrap().paths.len() == 4));
    assert!(app.path.is_none() && !app.pending_auth());
}

#[test]
fn external_vault_copy_is_opt_in_and_unlock_stays_visible_in_compact_windows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("External.anonvault");
    let (_, data) = vault::seal(
        Import::PublicChainKey(&hex::encode([5; 32])),
        "synthetic password",
    )
    .unwrap();
    vault::write_new(&path, &data).unwrap();
    let mut app = App::default();
    app.choose_vault(Some(path)).unwrap();
    assert!(matches!(&app.screen, Screen::Setup(s) if !s.save_copy));
    let ctx = egui::Context::default();
    theme(&ctx);
    let size = vec2(440., 500.);
    let mut atlas = Atlas::default();
    press(
        &mut app,
        &ctx,
        size,
        &mut atlas,
        "Save a copy in Vaults after unlock",
        0.,
    );
    assert!(matches!(&app.screen, Screen::Setup(s) if s.save_copy));
    let out = frame(&mut app, &ctx, size, 1.);
    assert_control_visible(&out, "Unlock vault", ui::CONTROL);
    assert!(!vaults::folder().unwrap().exists());
    press(&mut app, &ctx, size, &mut atlas, "Change file", 2.);
    assert!(matches!(&app.screen, Screen::Setup(s) if !s.save_copy));
    assert!(app.path.is_none());
}

#[test]
fn chosen_vault_accepts_keyboard_input_and_retries_without_reselecting() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sample.anonvault");
    let password = "synthetic test vault";
    let (_, data) = vault::seal(Import::PublicChainKey(&hex::encode([4u8; 32])), password).unwrap();
    vault::write_new(&path, &data).unwrap();
    let mut app = App {
        path: Some(path.clone()),
        ..Default::default()
    };
    let ctx = egui::Context::default();
    theme(&ctx);
    let size = vec2(440., 500.);
    let submit = |app: &mut App, text: &str, time: f64| {
        for offset in 0..3 {
            frame(app, &ctx, size, time + offset as f64);
        }
        frame_with(
            app,
            &ctx,
            size,
            time + 3.,
            vec![egui::Event::Text(text.into())],
        );
        for pressed in [true, false] {
            let enter = egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers: Default::default(),
            };
            frame_with(
                app,
                &ctx,
                size,
                time + if pressed { 4. } else { 5. },
                vec![enter],
            );
        }
    };
    submit(&mut app, "wrong", 0.);
    assert!(matches!(app.note, Some((_, Tone::Problem))));
    assert!(matches!(&app.screen, Screen::Setup(s) if s.password.is_empty()));
    assert_eq!(app.path.as_ref(), Some(&path));
    submit(&mut app, password, 6.);
    assert!(matches!(app.screen, Screen::Ready(..)));
}

#[test]
fn setup_choices_and_backup_controls_work_at_every_size() {
    for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut app = App::default();
        let mut atlas = Atlas::default();
        for (i, (label, mode)) in [
            ("Import phrase", Mode::Phrase),
            ("Back", Mode::Open),
            ("Import EVM key", Mode::Key),
            ("Back", Mode::Open),
            ("New wallet", Mode::Create),
        ]
        .into_iter()
        .enumerate()
        {
            press(&mut app, &ctx, size, &mut atlas, label, i as f64);
            assert!(
                matches!(&app.screen, Screen::Setup(s) if s.mode==mode),
                "{label} / {size:?}"
            );
        }
        for i in 5..=7 {
            let out = frame(&mut app, &ctx, size, i as f64);
            atlas.apply(&out.textures_delta);
            if i == 7 {
                assert_control_visible(&out, "Generate recovery phrase", 44.);
            }
        }
        // Use a synthetic, invalid backup to exercise the grid and scrolling.
        let Screen::Setup(s) = &mut app.screen else {
            unreachable!()
        };
        s.mode = Mode::Words;
        s.generated = Zeroizing::new("abcdefgh ".repeat(24));
        app.page += 1;
        press(
            &mut app,
            &ctx,
            size,
            &mut atlas,
            "Hide words and verify backup",
            8.,
        );
        assert!(matches!(&app.screen,Screen::Setup(s) if s.mode==Mode::Check));
        press(&mut app, &ctx, size, &mut atlas, "Discard setup", 10.);
        assert!(
            matches!(&app.screen,Screen::Setup(s) if s.mode==Mode::Open && s.generated.is_empty())
        );
    }
}

#[test]
fn request_routes_work_in_both_home_layouts() {
    for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut app = app();
        let mut atlas = Atlas::default();
        press(&mut app, &ctx, size, &mut atlas, "Paste request", 0.);
        assert!(matches!(app.screen, Screen::Paste(..)));
        app.dispatch(Event::Back).unwrap();
        press(&mut app, &ctx, size, &mut atlas, "Secure transfer", 1.);
        assert!(matches!(app.screen, Screen::Secure(..)), "{size:?}");
        let _ = ctx.run(egui::RawInput::default(), |ctx| app.draw(ctx));
        assert!(matches!(app.screen, Screen::Secure(..)), "{size:?}");
    }
}

#[test]
fn about_controls_are_reachable_from_both_starting_points() {
    for (mut screen, locked) in [(App::default(), true), (app(), false)] {
        for (size, scale) in [
            (vec2(440., 500.), 2.),
            (vec2(680., 780.), 1.5),
            (vec2(1280., 800.), 1.),
        ] {
            let ctx = egui::Context::default();
            theme(&ctx);
            ctx.set_pixels_per_point(scale);
            let mut atlas = Atlas::default();
            for (step, label) in ["About", "Air gap", "Source & audit", "Back"]
                .iter()
                .enumerate()
            {
                press(&mut screen, &ctx, size, &mut atlas, label, step as f64);
                assert!(
                    matches!(
                        (&screen.about, step),
                        (Some(about::Topic::Overview), 0)
                            | (Some(about::Topic::AirGap), 1)
                            | (Some(about::Topic::Audit), 2)
                            | (None, 3)
                    ),
                    "{size:?} / {label}"
                );
            }
            assert_eq!(matches!(screen.screen, Screen::Setup(_)), locked);
        }
    }
}

#[test]
fn update_controls_are_reachable_at_every_size_without_starting_a_check() {
    for size in [vec2(440., 500.), vec2(680., 780.), vec2(1280., 800.)] {
        let mut screen = App::default();
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut atlas = Atlas::default();
        for (i, label) in [
            "Updates",
            "Back",
            "About",
            "Updates and release notes",
            "Back",
            "Back",
        ]
        .iter()
        .enumerate()
        {
            press(&mut screen, &ctx, size, &mut atlas, label, i as f64);
            assert_eq!(screen.updates.open, matches!(i, 0 | 3));
            assert!(!screen.updates.checking());
        }
        screen.updates = updates_ui::View::example();
        press(&mut screen, &ctx, size, &mut atlas, "Back", 7.);
        press(&mut screen, &ctx, size, &mut atlas, "Update available", 8.);
        assert!(screen.updates.open && !screen.updates.checking());
        let out = frame(&mut screen, &ctx, size, 9.);
        let (content, viewport) = extent(&ctx);
        assert!(content.x <= viewport.width() + 1.);
        assert!(out.shapes.iter().any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.job.text=="What’s new in v0.1.1")));
    }
}

#[test]
fn weekly_update_controls_allow_opt_out_and_show_bundled_notes_offline() {
    let size = vec2(680., 850.);
    let mut screen = App {
        updates: updates_ui::View::startup(),
        ..App::default()
    };
    let ctx = egui::Context::default();
    theme(&ctx);
    let mut atlas = Atlas::default();
    assert!(updates::schedule::enabled());
    for (i, label) in [
        "Updates",
        "Check for updates weekly",
        &format!("What’s new in v{}", updates::INSTALLED),
    ]
    .iter()
    .enumerate()
    {
        press(&mut screen, &ctx, size, &mut atlas, label, i as f64);
        assert!(!screen.updates.checking());
    }
    assert!(!updates::schedule::enabled());
    let out = frame(&mut screen, &ctx, size, 4.);
    let notes: Value = serde_json::from_str(include_str!("../assets/updates.json")).unwrap();
    let visible = |label: &str| {
        out.shapes
            .iter()
            .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.job.text == label))
    };
    assert!(visible("Check for updates") && visible("Open update file"));
    for note in notes["highlights"].as_array().unwrap() {
        assert!(visible(note.as_str().unwrap()));
    }
    press(&mut screen, &ctx, size, &mut atlas, "Back", 5.);
    let _ = frame(&mut screen, &ctx, size, 12.);
    let _ = frame(&mut screen, &ctx, size, 20.);
    assert!(!screen.updates.open && !screen.updates.checking());
}

#[test]
fn dashboard_preserves_identity_and_only_offers_supported_routes() {
    // Let every row paint, even when a long unbroken filename wraps many times.
    // The normal-height tests separately check what is visible before scrolling.
    let filename = format!("{}.anonvault", "Sample".repeat(35));
    for mut app in [app(), public_app()] {
        app.path = Some(Path::new("vaults").join(&filename));
        let Screen::Ready(wallet, _) = &app.screen else {
            unreachable!()
        };
        let public = wallet.display_address();
        let private = wallet.private_address();
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut time = 0.;
        let mut settled = |app: &mut App, width| {
            let size = vec2(width, 1600.);
            for _ in 0..2 {
                frame(app, &ctx, size, time);
                time += 0.1;
            }
            frame(app, &ctx, size, time)
        };
        for width in [440., 559., 560., 680., 959., 960., 1047., 1048., 1280.] {
            let out = settled(&mut app, width);
            let (size, viewport) = extent(&ctx);
            assert!(
                size.x <= viewport.width() + 1.,
                "{width}: {size:?} / {viewport:?}"
            );
            let shown = |value: &str| {
                out.shapes.iter().any(|clipped| {
                    let egui::Shape::Text(t) = &clipped.shape else {
                        return false;
                    };
                    // The layout job retains the original string even after ellipsis.
                    if t.galley.text() != value {
                        return false;
                    }
                    let bounds = t.galley.rect.translate(t.pos.to_vec2());
                    assert!(
                        !t.galley.elided && clipped.clip_rect.contains_rect(bounds),
                        "Truncated or clipped at {width}: {bounds:?}"
                    );
                    true
                })
            };
            assert!(shown(&filename), "Filename missing at {width}");
            assert!(shown(&public), "Public address missing at {width}");
            if let Some(address) = &private {
                assert!(shown(address), "Private address missing at {width}");
            }
            for label in [
                "Lock",
                "Open request file",
                "Paste request",
                "Secure transfer",
            ] {
                assert!(shown(label), "{label} missing at {width}");
            }
            for label in ["Connect on this computer", PHONE] {
                assert_eq!(shown(label), private.is_some(), "{label} at {width}");
            }
        }

        app.dispatch(Event::Lock).unwrap();
        let locked = settled(&mut app, 680.);
        assert_control_visible(&locked, "Unlock vault", ui::CONTROL);
        for clipped in &locked.shapes {
            if let egui::Shape::Text(t) = &clipped.shape {
                let value = t.galley.text();
                assert!(!value.contains(public.as_str()));
                assert!(private
                    .as_deref()
                    .is_none_or(|address| !value.contains(address)));
            }
        }
    }
}

#[test]
fn home_screens_fit_the_minimum_window_width() {
    for (name, mut app) in home_states() {
        let ctx = egui::Context::default();
        theme(&ctx);
        ctx.memory_mut(|m| m.set_everything_is_visible(true));
        for i in 0..4 {
            frame(&mut app, &ctx, vec2(440., 500.), i as f64);
        }
        let (size, viewport) = extent(&ctx);
        assert!(
            size.x <= viewport.width() + 1.,
            "{name}: {size:?} / {viewport:?}"
        );
    }
}

fn frame(app: &mut App, ctx: &egui::Context, size: Vec2, time: f64) -> egui::FullOutput {
    frame_with(app, ctx, size, time, vec![])
}
fn frame_with(
    app: &mut App,
    ctx: &egui::Context,
    size: Vec2,
    time: f64,
    events: Vec<egui::Event>,
) -> egui::FullOutput {
    ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            time: Some(time),
            events,
            ..Default::default()
        },
        |ctx| app.draw_at(ctx, CLOCK),
    )
}
/// Press the control labelled `label` as a person would: point, press,
/// release and move away. Frames run from `time` to `time + 0.3`.
fn press(
    app: &mut App,
    ctx: &egui::Context,
    size: Vec2,
    atlas: &mut Atlas,
    label: &str,
    time: f64,
) {
    let mut time = time;
    // Let font scaling and the page's placement settle before locating a control.
    for _ in 0..2 {
        let out = frame(app, ctx, size, time);
        atlas.apply(&out.textures_delta);
    }
    let find = |out: &egui::FullOutput| {
        out.shapes.iter().find_map(|clipped| match &clipped.shape {
            egui::Shape::Text(t) if t.galley.job.text == label => {
                Some(t.galley.rect.translate(t.pos.to_vec2()).center())
            }
            _ => None,
        })
    };
    let out = frame(app, ctx, size, time);
    atlas.apply(&out.textures_delta);
    let mut pos = find(&out).unwrap_or_else(|| panic!("{label} is not on screen"));
    // The pinned header sits outside the scrolling content viewport.
    let visible = |point: Pos2| {
        extent(ctx).1.contains(point)
        || (point.y < ui::BAR && out.shapes.iter().any(|s| {
            matches!(&s.shape, egui::Shape::Text(t) if t.galley.job.text == label && s.clip_rect.contains(point))
        }))
    };
    if !visible(pos) {
        let scroll = egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: vec2(0., -size.y),
            modifiers: Default::default(),
        };
        let move_to = egui::Event::PointerMoved(extent(ctx).1.center());
        let out = frame_with(app, ctx, size, time, vec![move_to, scroll]);
        atlas.apply(&out.textures_delta);
        for _ in 0..10 {
            time += 0.05;
            let out = frame(app, ctx, size, time);
            atlas.apply(&out.textures_delta);
            pos = find(&out).unwrap();
        }
    }
    assert!(visible(pos), "{label} is outside the viewport at {pos:?}");
    let button = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    };
    let steps = [
        vec![egui::Event::PointerMoved(pos), button(true)],
        vec![button(false)],
        vec![egui::Event::PointerGone],
    ];
    let page = app.page;
    for (step, events) in steps.into_iter().enumerate() {
        let out = frame_with(app, ctx, size, time + 0.1 * (step + 1) as f64, events);
        atlas.apply(&out.textures_delta);
        // A new page may have just created a real-time pairing. Never advance
        // that page to the gallery's fixed clock on the pointer-away frame.
        if page != app.page {
            break;
        }
    }
}
fn extent(ctx: &egui::Context) -> (Vec2, Rect) {
    ctx.data(|d| d.get_temp(egui::Id::new("screen-size")).unwrap())
}
#[test]
fn review_fits_the_minimum_window_width() {
    for &name in EXAMPLES.iter().chain(["large", "long-message"].iter()) {
        let mut app = sample(name);
        if let Screen::Review(_, review, _) = &app.screen {
            for notice in review.sections().iter().flat_map(|s| &s.notices) {
                assert!(
                    !notice.contains("pool fee") && !notice.contains("Estimates use"),
                    "{name}"
                );
            }
        }
        let ctx = egui::Context::default();
        theme(&ctx);
        ctx.memory_mut(|m| m.set_everything_is_visible(true));
        for i in 0..4 {
            frame(&mut app, &ctx, vec2(440., 500.), i as f64);
        }
        let (size, viewport) = extent(&ctx);
        assert!(
            size.x <= viewport.width() + 1.,
            "{name}: {size:?} / {viewport:?}"
        );
    }
}

#[test]
fn setup_only_uses_protected_review_and_reject_drops_the_key() {
    let mut app = sample("setup");
    let Screen::Review(_, r, _) = &app.screen else {
        panic!()
    };
    assert!(r.is_setup());
    assert_eq!(r.label(), "Authorize account setup");
    assert!(app.reply_key.is_some());
    app.dispatch(Event::Reject).unwrap();
    assert!(app.reply_key.is_none());
    assert!(matches!(app.screen, Screen::Setup(_)));
}

#[test]
#[ignore = "write synthetic native review screens to target/screens"]
fn render_screens() {
    render_overview();
    let dir = Path::new("target/screens");
    fs::create_dir_all(dir).unwrap();
    for &name in EXAMPLES {
        let mut app = sample(name);
        render_to(&mut app, dir, name);
    }
}

#[test]
#[ignore = "write wallet handoff screens to target/flows"]
fn render_flow_screens() {
    let dir = Path::new("target/flows");
    fs::create_dir_all(dir).unwrap();
    for (name, mut app) in home_states() {
        render_to(&mut app, dir, name);
    }
    let mut ready = app();
    render_to(&mut ready, dir, "ready");
    ready.dispatch(Event::Paste).unwrap();
    render_to(&mut ready, dir, "paste");
    let mut paired = app();
    let Screen::Ready(w, _) = paired.screen else {
        panic!()
    };
    paired.screen = Screen::Secure(
        w,
        secure::Pairing::new(CLOCK).unwrap(),
        Zeroizing::new(String::new()),
    );
    render_to(&mut paired, dir, "secure");
    paired.screen = Screen::Reply(handoff::Reply::new(
        Zeroizing::new(vec![b'x'; 3200]),
        CLOCK + 180,
        "Encrypted private approval",
    ));
    render_to(&mut paired, dir, "protected-reply");
    let mut hashes = serde_json::Map::new();
    for source in ["web", "extension", "mobile", "cli"] {
        for name in [
            "account",
            "native",
            "view",
            "sign-in",
            "setup",
            "payment",
            "unshield",
            "gateway-paymaster",
        ] {
            let mut app = client_sample(name, Some(source));
            render_to(&mut app, dir, &format!("{source}-{name}"));
            let Screen::Review(w, r, _) = app.screen else {
                panic!()
            };
            hashes.insert(format!("{source}-{name}"), json!(r.request_hash()));
            if name != "account" && name != "native" {
                continue;
            }
            let label = r.transfer_reply_label().unwrap();
            let until = r.expires_at();
            let bytes = r.approve(&w, CLOCK).unwrap();
            drop(w);
            // Published walkthrough QR codes are deliberately non-actionable.
            let mut preview: Value = serde_json::from_slice(&bytes).unwrap();
            preview["id"] = json!("DEMO ONLY");
            if name == "native" {
                preview["result"]["signedTransaction"] = json!("x".repeat(226));
            }
            let mut reply = handoff::Reply::new(
                Zeroizing::new(serde_json::to_vec(&preview).unwrap()),
                until,
                label,
            );
            reply.show_qr = source == "mobile";
            app.screen = Screen::Reply(reply);
            render_to(&mut app, dir, &format!("{source}-{name}-reply"));
        }
    }
    fs::write(
        dir.join("fingerprints.json"),
        serde_json::to_vec_pretty(&hashes).unwrap(),
    )
    .unwrap();
}

// The key screens as a person sees them: at a real window size and cut off
// where the window ends, not stretched tall enough to show everything.
#[test]
#[ignore = "write key screens at real window sizes to target/windows"]
fn render_window_screens() {
    let dir = Path::new("target/windows");
    fs::create_dir_all(dir).unwrap();
    // The smallest window allowed, the default window and a laptop-sized one.
    for (w, h) in [(440., 500.), (680., 780.), (1280., 800.)] {
        let mut states = home_states();
        states.push(("ready", app()));
        let mut paste = app();
        paste.dispatch(Event::Paste).unwrap();
        states.push(("paste", paste));
        let mut secure = app();
        let Screen::Ready(wallet, _) = secure.screen else {
            panic!()
        };
        secure.screen = Screen::Secure(
            wallet,
            secure::Pairing::new(CLOCK).unwrap(),
            Zeroizing::new(String::new()),
        );
        states.push(("secure", secure));
        let mut reply = app();
        reply.screen = Screen::Reply(handoff::Reply::new(
            Zeroizing::new(vec![b'x'; 3200]),
            CLOCK + 180,
            "Encrypted private approval",
        ));
        states.push(("reply", reply));
        states.push(("review", client_sample("payment", Some("extension"))));
        states.push(("review-bundle", sample("multicall")));
        states.push(("blocked", sample("blocked")));
        for (name, mut app) in states {
            let ctx = egui::Context::default();
            theme(&ctx);
            ctx.set_pixels_per_point(1.5);
            let size = vec2(w, h);
            let mut atlas = Atlas::default();
            let start = if name == "ready-phone" {
                press(&mut app, &ctx, size, &mut atlas, PHONE, 0.);
                // Let the Wi-Fi disclosure and its scroll animation both finish.
                for tick in 9..=19 {
                    let out = frame(&mut app, &ctx, size, tick as f64 / 10.);
                    atlas.apply(&out.textures_delta);
                }
                2
            } else {
                0
            };
            for i in start..start + 3 {
                let out = frame(&mut app, &ctx, size, i as f64);
                atlas.apply(&out.textures_delta);
                if i == start + 2 {
                    if name == "ready-phone" {
                        assert_control_visible(&out, "Start local network link", ui::CONTROL);
                    }
                    atlas.render(&ctx, out, size, &dir.join(format!("{name}-{w}x{h}.png")));
                }
            }
        }
    }
}

// Every type role by name, and the look-alike characters in Geist Mono and in
// egui's Hack, so the value face can be judged before it is swapped.
#[test]
#[ignore = "write the type specimen to target/windows/specimen.png"]
fn render_specimen() {
    let dir = Path::new("target/windows");
    fs::create_dir_all(dir).unwrap();
    let ctx = egui::Context::default();
    theme(&ctx);
    let mut fonts = ui::fonts();
    let hack = egui::FontFamily::Name("hack".into());
    let fallback = fonts.families[&egui::FontFamily::Monospace][1..].to_vec();
    let faces = std::iter::once("Hack".to_owned()).chain(fallback);
    fonts.families.insert(hack.clone(), faces.collect());
    ctx.set_fonts(fonts);
    ctx.set_pixels_per_point(1.5);
    let mut atlas = Atlas::default();
    let mut size = vec2(720., 1400.);
    for i in 0..3 {
        let mut bottom = 0.;
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                time: Some(i as f64),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().inner_margin(ui::XL).fill(ui::BG))
                    .show(ctx, |ui| {
                        for role in ui::Role::ALL {
                            ui.label(ui::text(
                                format!("{role:?} · Unlock vault 0x8e7B 0123"),
                                role,
                            ));
                        }
                        for (name, family) in [
                            (ui::MONO, egui::FontFamily::Monospace),
                            ("Hack", hack.clone()),
                        ] {
                            ui::rule(ui);
                            ui::label(ui, Role::Label, name);
                            for (text, size) in [
                                ("0O Dd 1lI 8B 6b 5S", 24.),
                                (TO, 14.),
                                ("0x8e7B94f6378D483aF5a071c85921dccEB524f06C", 14.),
                                ("3f9a0c1e  7b2d4c88  a1d06e5b  94c3e57b", 16.),
                            ] {
                                ui.label(
                                    egui::RichText::new(text)
                                        .font(egui::FontId::new(size, family.clone()))
                                        .color(ui::INK),
                                );
                            }
                        }
                        bottom = ui.cursor().top() + ui::XL;
                    });
            },
        );
        atlas.apply(&out.textures_delta);
        if i == 2 {
            atlas.render(&ctx, out, size, &dir.join("specimen.png"));
        }
        size.y = bottom.ceil();
    }
}

pub(super) fn render_to(app: &mut App, dir: &Path, name: &str) {
    let ctx = egui::Context::default();
    theme(&ctx);
    ctx.set_pixels_per_point(1.5);
    let mut size = vec2(720., 5700.);
    let mut atlas = Atlas::default();
    // Open what these renders are for, the way a person would.
    match name {
        "ready-phone" => press(app, &ctx, size, &mut atlas, PHONE, 0.),
        "details" => press(app, &ctx, size, &mut atlas, "Technical details", 0.),
        _ => {}
    }
    for i in 0..5 {
        let out = frame(app, &ctx, size, 1. + i as f64);
        atlas.apply(&out.textures_delta);
        let (content, viewport) = extent(&ctx);
        assert!(
            content.x <= viewport.width() + 1.,
            "{name}: {content:?} / {viewport:?}"
        );
        if i == 4 {
            assert!(content.y <= viewport.height() + 1.);
            atlas.render(&ctx, out, size, &dir.join(format!("{name}.png")));
        }
        // Keep the top bar and footer; give the page exactly its natural height.
        size.y = (size.y - viewport.height() + content.y).ceil().max(500.);
    }
}

#[derive(Default)]
struct Texture {
    width: usize,
    height: usize,
    pixels: Vec<Color>,
}
impl Texture {
    fn sample(&self, uv: Vec2) -> [f32; 4] {
        let x = (uv.x * self.width as f32 - 0.5).clamp(0., (self.width - 1) as f32);
        let y = (uv.y * self.height as f32 - 0.5).clamp(0., (self.height - 1) as f32);
        let pixel = |dx: usize, dy: usize| {
            self.pixels[(y as usize + dy).min(self.height - 1) * self.width
                + (x as usize + dx).min(self.width - 1)]
        };
        let (a, b, c, d) = (pixel(0usize, 0usize), pixel(1, 0), pixel(0, 1), pixel(1, 1));
        let mix = |a: f32, b: f32, t: f32| a + (b - a) * t;
        std::array::from_fn(|i| {
            mix(
                mix(a[i] as f32, b[i] as f32, x.fract()),
                mix(c[i] as f32, d[i] as f32, x.fract()),
                y.fract(),
            ) / 255.
        })
    }
}

#[derive(Default)]
struct Atlas {
    textures: HashMap<egui::TextureId, Texture>,
    pending_free: Vec<egui::TextureId>,
}
impl Atlas {
    fn apply(&mut self, textures: &egui::TexturesDelta) {
        // A frame can still draw a texture marked for release in that frame.
        for id in self.pending_free.drain(..) {
            self.textures.remove(&id);
        }
        self.pending_free.clone_from(&textures.free);
        for (id, d) in &textures.set {
            let texture = self.textures.entry(*id).or_default();
            let pixels: Vec<_> = match &d.image {
                ImageData::Color(image) => image.pixels.clone(),
                ImageData::Font(image) => image.srgba_pixels(None).collect(),
            };
            let [w, h] = d.image.size();
            if let Some([x, y]) = d.pos {
                for (i, line) in pixels.chunks_exact(w).enumerate() {
                    let pos = x + (y + i) * texture.width;
                    texture.pixels[pos..pos + w].copy_from_slice(line);
                }
            } else {
                *texture = Texture {
                    width: w,
                    height: h,
                    pixels,
                };
            }
        }
    }
    fn render(&self, ctx: &egui::Context, out: egui::FullOutput, size: Vec2, path: &Path) {
        let scale = out.pixels_per_point;
        let (w, h) = (
            (size.x * scale).round() as usize,
            (size.y * scale).round() as usize,
        );
        let mut rgb = vec![255u8; w * h * 3];
        let cross = |u: Vec2, v: Vec2| u.x * v.y - u.y * v.x;
        for job in ctx.tessellate(out.shapes, scale) {
            let Primitive::Mesh(m) = job.primitive else {
                panic!("Unsupported callback")
            };
            let texture = &self.textures[&m.texture_id];
            for tri in m.indices.chunks_exact(3) {
                let [a, b, c] = [0, 1, 2].map(|i| m.vertices[tri[i] as usize]);
                let clip = Rect::from_two_pos(a.pos, b.pos)
                    .union(Rect::from_min_max(c.pos, c.pos))
                    .intersect(job.clip_rect);
                let (u, v) = (b.pos - a.pos, c.pos - a.pos);
                let det = cross(u, v);
                if det.abs() < 1e-7 {
                    continue;
                }
                for y in
                    (clip.top() * scale) as usize..h.min((clip.bottom() * scale).ceil() as usize)
                {
                    for x in (clip.left() * scale) as usize
                        ..w.min((clip.right() * scale).ceil() as usize)
                    {
                        let delta =
                            pos2((x as f32 + 0.5) / scale, (y as f32 + 0.5) / scale) - a.pos;
                        let (j, k) = (cross(delta, v) / det, cross(u, delta) / det);
                        let i = 1. - j - k;
                        if i.min(j).min(k) < -0.00001 {
                            continue;
                        }
                        let tex = texture
                            .sample(a.uv.to_vec2() * i + b.uv.to_vec2() * j + c.uv.to_vec2() * k);
                        let color = |n: usize| {
                            tex[n]
                                * (a.color[n] as f32 * i
                                    + b.color[n] as f32 * j
                                    + c.color[n] as f32 * k)
                        };
                        let bg = 1. - color(3) / 255.;
                        let offset = (y * w + x) * 3;
                        for n in 0..3 {
                            rgb[offset + n] =
                                (color(n) + rgb[offset + n] as f32 * bg).round() as u8;
                        }
                    }
                }
            }
        }
        let mut encoder = png::Encoder::new(fs::File::create(path).unwrap(), w as u32, h as u32);
        encoder.set_color(png::ColorType::Rgb);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&rgb)
            .unwrap();
    }
}

#[test]
fn refusal_and_expiry_have_no_approval_path() {
    let mut blocked = sample("blocked");
    assert!(blocked.dispatch(Event::Approve).is_err());
    let mut app = sample("send");
    assert!(app.dispatch(Event::Approve).is_err()); // comparison alone
    let ctx = egui::Context::default();
    theme(&ctx);
    let _ = ctx.run(Default::default(), |ctx| app.draw_at(ctx, CLOCK + 272));
    assert!(matches!(app.screen, Screen::Setup(_)));
    assert!(app.dispatch(Event::Approve).is_err());
}

#[test]
fn every_proof_call_and_authorization_requires_separate_acknowledgement() {
    for (name, steps) in [
        ("groups", 2),
        ("multicall", 3),
        ("type4", 4),
        ("gateway-split", 2),
        ("dual-delegation", 3),
        ("sponsored-bundle", 5),
        ("related-bundle", 3),
        ("approval-batch", 5),
        ("unlimited", 1),
        ("operator-grant", 1),
        ("unlisted-transfer", 1),
        ("message", 1),
    ] {
        let mut app = sample(name);
        let Screen::Review(_, r, c) = &mut app.screen else {
            unreachable!()
        };
        c.checked = true;
        assert_eq!(r.sections().len(), steps);
        assert!(!c.ready(r), "missing acknowledgements for {name}");
        let ctx = egui::Context::default();
        theme(&ctx);
        frame(&mut app, &ctx, vec2(720., 2100.), 0.);
        assert!(matches!(
            app.screen,
            Screen::Review(_, _, Consent { checked: false, .. })
        ));
    }
}

#[test]
fn real_button_requires_pointer_inside_and_focus() {
    // Exercise the actual button and egui pointer capture without dispatching
    // an event or bringing up a native save dialog.
    let mut app = sample("send");
    let Screen::Review(_, r, c) = &mut app.screen else {
        unreachable!()
    };
    let ctx = egui::Context::default();
    theme(&ctx);
    let inside = pos2(520., 32.);
    let press = |pressed| egui::Event::PointerButton {
        pos: inside,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    };
    let mut run = |time, focused, events| {
        let mut ok = false;
        let _ = ctx.run(
            egui::RawInput {
                time: Some(time),
                focused,
                events,
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(720., 120.))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ok = matches!(review_ui::actions(ui, r, c), Some(Event::Approve));
                });
            },
        );
        ok
    };
    assert!(!run(0., true, vec![egui::Event::PointerMoved(inside)]));
    assert!(!run(0.1, true, vec![press(true)]));
    assert!(!run(
        0.5,
        true,
        vec![egui::Event::PointerMoved(pos2(500., 110.))]
    ));
    assert!(!run(2., true, vec![egui::Event::PointerMoved(inside)]));
    assert!(!run(2.1, true, vec![press(false)]));
    assert!(!run(3., true, vec![press(true)]));
    assert!(!run(3.5, false, vec![]));
    assert!(!run(5., true, vec![]));
    assert!(!run(5.1, true, vec![press(false)]));
    assert!(!run(6., true, vec![press(true)]));
    assert!(!run(6.7, true, vec![]));
    assert!(run(7.3, true, vec![]));
    assert!(!run(7.4, true, vec![]));
}

// Documentation only. Render selected rows with the same section widget as
// the executable. These excerpts cannot be used as an approval surface.
fn render_overview() {
    let cases = [
        (
            "side-a",
            [
                "Network",
                "Swap fee",
                "Debit excluding change",
                "Valid until",
            ],
        ),
        ("shield", ["Network", "Route", "Fees", "Estimated arrival"]),
        (
            "gateway-withdrawal",
            [
                "Payout recipient",
                "Est. gateway fee · 0.13%",
                "Est. integrator fee",
                "Est. recipient gets",
            ],
        ),
        (
            "multicall",
            [
                "Contract",
                "Calls",
                "If a call fails",
                "Native value in calls",
            ],
        ),
        (
            "execute",
            [
                "Calls",
                "If a call fails",
                "Private fee",
                "Minimum gas limit",
            ],
        ),
        (
            "delegation",
            ["Network", "Contract", "Delegate to", "Authorization nonce"],
        ),
    ];
    draw_overview("overview", cases.map(|(name, labels)| (name, 0, labels)));
    draw_overview(
        "device-overview",
        [
            (
                "gas",
                0,
                [
                    "Key purpose",
                    "Key network",
                    "Public address",
                    "Account index",
                ],
            ),
            (
                "stealth",
                0,
                [
                    "Key purpose",
                    "Key network",
                    "Public address",
                    "Account index",
                ],
            ),
            (
                "sponsored-bundle",
                0,
                [
                    "Signing account",
                    "Bundle account",
                    "Calls",
                    "Authorizations",
                ],
            ),
            (
                "stealth-bundle",
                0,
                [
                    "Signing account",
                    "Account",
                    "If a call fails",
                    "Bundle nonce",
                ],
            ),
            (
                "dual-delegation",
                1,
                ["Authorization", "Role", "Account", "Authorization nonce"],
            ),
            (
                "dual-delegation",
                2,
                ["Authorization", "Role", "Account", "Authorization nonce"],
            ),
        ],
    );
}

fn draw_overview(output: &str, cases: [(&str, usize, [&str; 4]); 6]) {
    let cards = cases.map(|(name, index, labels)| {
        let Screen::Review(_, review, _) = sample(name).screen else {
            unreachable!()
        };
        let mut card = review.sections()[index].clone();
        card.rows.retain(|(label, _)| labels.contains(label));
        assert_eq!(card.rows.len(), labels.len(), "{name}");
        card.notices.clear();
        card.details.clear();
        card
    });
    let ctx = egui::Context::default();
    theme(&ctx);
    ctx.set_pixels_per_point(1.5);
    let mut atlas = Atlas::default();
    let mut size = vec2(1340., 1200.);
    for i in 0..4 {
        let mut bottom = 0.;
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                time: Some(i as f64),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().inner_margin(26).fill(ui::BG))
                    .show(ctx, |ui| {
                        ui.spacing_mut().item_spacing = vec2(18., 18.);
                        ui.horizontal(|ui| {
                            ui.label(
                                Text::new("Anon   /   Desktop signer")
                                    .size(24.)
                                    .strong()
                                    .color(INK),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        Text::new("REVIEW EXCERPTS    /    EXAMPLES")
                                            .monospace()
                                            .size(15.)
                                            .color(Tone::Caution.text()),
                                    );
                                },
                            );
                        });
                        for (i, pair) in cards.chunks_exact(2).enumerate() {
                            ui.columns(2, |col| {
                                for (j, card) in pair.iter().enumerate() {
                                    review_ui::card(&mut col[j], |ui| {
                                        review_ui::section(ui, card, 2 * i + j, "", |_| ())
                                    });
                                }
                            });
                        }
                        bottom = ui.next_widget_position().y;
                    });
            },
        );
        atlas.apply(&out.textures_delta);
        if i == 3 {
            assert!(bottom <= size.y && size.y < 1200., "{bottom} / {size:?}");
            atlas.render(
                &ctx,
                out,
                size,
                &Path::new("target").join(format!("{output}.png")),
            );
        }
        size.y = bottom.ceil() + 8.;
    }
}
