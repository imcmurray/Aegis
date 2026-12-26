//! Integration tests for the native `aegis` CLI.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aegis"))
}

struct Harness {
    data: PathBuf,
    runtime: PathBuf,
    pwfile: PathBuf,
    clip: PathBuf,
    _tmp: tempfile_dir::Tmp,
}

mod tempfile_dir {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    pub struct Tmp(pub PathBuf);
    impl Tmp {
        pub fn new() -> Self {
            let n = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = std::env::temp_dir().join(format!("aegis-cli-test-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

impl Harness {
    fn new() -> Self {
        let tmp = tempfile_dir::Tmp::new();
        let data = tmp.0.join("data");
        let runtime = tmp.0.join("run");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        let pwfile = tmp.0.join("pw");
        write_secret_file(&pwfile, "correct horse battery staple");
        let clip = tmp.0.join("clip");
        Self {
            data,
            runtime,
            pwfile,
            clip,
            _tmp: tmp,
        }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(bin());
        c.env("AEGIS_CLIPBOARD_FILE", &self.clip)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--runtime-dir")
            .arg(&self.runtime);
        c
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let mut c = self.cmd();
        c.args(args);
        let out = c.output().expect("run aegis");
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn run_pw(&self, args: &[&str], pwfile: &Path) -> (i32, String, String) {
        let mut c = self.cmd();
        c.arg("--passphrase-file").arg(pwfile).args(args);
        let out = c.output().expect("run aegis");
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn rpc_line(&self, json: &str) -> (i32, String, String) {
        let mut c = self.cmd();
        c.arg("rpc").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(json.as_bytes())
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
        drop(child.stdin.take());
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn stop_agent(&self) {
        let _ = self.run(&["agent", "stop"]);
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop_agent();
    }
}

fn json_vault_id(stdout: &str) -> Option<String> {
    let key = "\"vault_id\":\"";
    let i = stdout.find(key)? + key.len();
    let rest = &stdout[i..];
    let end = rest.find('"')?;
    let id = &rest[..end];
    if id.is_empty() || id == "null" {
        None
    } else {
        Some(id.to_string())
    }
}

fn write_secret_file(path: &Path, s: &str) {
    fs::write(path, s).unwrap();
    let mut p = fs::metadata(path).unwrap().permissions();
    p.set_mode(0o600);
    fs::set_permissions(path, p).unwrap();
}

#[test]
fn help_has_no_example_secret() {
    let out = Command::new(bin()).arg("--help").output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("Aegis"));
    assert!(!s.to_lowercase().contains("correct horse"));
    assert!(!s.contains("--passphrase "));
}

#[test]
fn protocol_version_is_1() {
    let out = Command::new(bin())
        .arg("--protocol-version")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1");
}

#[test]
fn create_status_locked_without_agent() {
    let h = Harness::new();
    let (c, o, e) = h.run_pw(&["create"], &h.pwfile);
    assert_eq!(c, 0, "create failed: {e} {o}");
    let (c, o, e) = h.run(&["--json", "status"]);
    assert_eq!(c, 0, "status failed: {e} {o}");
    assert!(o.contains("\"has_vault\":true"), "{o}");
    assert!(o.contains("\"unlocked\":false"), "{o}");
}

#[test]
fn unlock_agent_search_copy_lock() {
    let h = Harness::new();
    let (c, o, e) = h.run_pw(&["create"], &h.pwfile);
    assert_eq!(c, 0, "create: {e} {o}");

    let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
    assert_eq!(c, 0, "unlock: {e} {o}");
    let (c, o, e) = h.run(&["agent", "status"]);
    assert_eq!(c, 0, "{e} {o}");
    assert!(o.contains("pid="), "{o}");
    let pid1 = o.trim().to_string();

    let upsert = r#"{"op":"upsert_entry","entry":{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","folder_id":null,"name":"Mail","urls":[],"username":"user-mail","password":"inbox-secret","notes":"","custom_fields":[],"tags":[],"created_at":1,"updated_at":1}}"#;
    let (c, o, e) = h.rpc_line(upsert);
    assert_eq!(c, 0, "upsert: {e} {o}");
    assert!(o.contains("\"type\":\"ok\"") || o.contains("\"type\":\"unlocked\""), "{o}");

    let (c, o, e) = h.run(&["search", "Mail"]);
    assert_eq!(c, 0, "search: {e} {o}");
    assert!(o.contains("Mail"), "{o}");
    assert!(!o.contains("inbox-secret"), "search leaked password: {o}");

    let (c, o, e) = h.run(&["copy", "Mail", "--no-clear"]);
    assert_eq!(c, 0, "copy: {e} {o}");
    let clip = fs::read_to_string(&h.clip).unwrap_or_default();
    assert_eq!(clip, "inbox-secret");

    let (c, o, e) = h.run(&["agent", "status"]);
    assert_eq!(c, 0, "{e} {o}");
    assert_eq!(o.trim(), pid1.trim(), "agent pid changed; KDF may have rerun");

    let (c, o, e) = h.run(&["lock"]);
    assert_eq!(c, 0, "lock: {e} {o}");
    let (c, o, e) = h.run(&["search", "Mail"]);
    assert_ne!(c, 0, "search after lock should fail: {o} {e}");
    assert!(
        e.contains("Locked") || o.contains("\"code\":\"locked\""),
        "expected Locked: stdout={o} stderr={e}"
    );
}

#[test]
fn export_import_new_identity() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    h.run_pw(&["unlock"], &h.pwfile);
    let upsert = r#"{"op":"upsert_entry","entry":{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","folder_id":null,"name":"Mail","urls":[],"username":"u","password":"secret-pw","notes":"","custom_fields":[],"tags":[],"created_at":1,"updated_at":1}}"#;
    h.rpc_line(upsert);

    let backup_pw = h._tmp.0.join("backup-pw");
    write_secret_file(&backup_pw, "backup horse battery");
    let aegis = h._tmp.0.join("vault.aegis");
    let (c, o, e) = h.run(&[
        "export",
        aegis.to_str().unwrap(),
        "--backup-passphrase-file",
        backup_pw.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "export: {e} {o}");
    assert!(aegis.is_file());

    let live2 = h._tmp.0.join("live2");
    write_secret_file(&live2, "another horse battery staple");
    let h2_data = h._tmp.0.join("data2");
    let h2_run = h._tmp.0.join("run2");
    fs::create_dir_all(&h2_data).unwrap();
    fs::create_dir_all(&h2_run).unwrap();
    let mut c = Command::new(bin());
    c.arg("--data-dir")
        .arg(&h2_data)
        .arg("--runtime-dir")
        .arg(&h2_run)
        .arg("import")
        .arg(&aegis)
        .arg("--backup-passphrase-file")
        .arg(&backup_pw)
        .arg("--new-passphrase-file")
        .arg(&live2);
    let out = c.output().unwrap();
    assert!(
        out.status.success(),
        "import: {} {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    let mut st = Command::new(bin());
    st.arg("--data-dir")
        .arg(&h2_data)
        .arg("--runtime-dir")
        .arg(&h2_run)
        .arg("--passphrase-file")
        .arg(&live2)
        .arg("unlock");
    assert!(st.output().unwrap().status.success());

    let mut se = Command::new(bin());
    se.arg("--data-dir")
        .arg(&h2_data)
        .arg("--runtime-dir")
        .arg(&h2_run)
        .arg("search")
        .arg("Mail");
    let out = se.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "search imported: {stdout} {}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("Mail"), "{stdout}");

    let mut stop = Command::new(bin());
    stop.arg("--data-dir")
        .arg(&h2_data)
        .arg("--runtime-dir")
        .arg(&h2_run)
        .arg("agent")
        .arg("stop");
    let _ = stop.output();
}

#[test]
fn import_without_replace_refuses_existing_vault() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    h.run_pw(&["unlock"], &h.pwfile);
    let upsert = r#"{"op":"upsert_entry","entry":{"id":"dddddddddddddddddddddddddddddddd","folder_id":null,"name":"Old","urls":[],"username":"u","password":"old-pw","notes":"","custom_fields":[],"tags":[],"created_at":1,"updated_at":1}}"#;
    h.rpc_line(upsert);
    let backup_pw = h._tmp.0.join("backup-pw");
    write_secret_file(&backup_pw, "backup horse battery");
    let aegis = h._tmp.0.join("vault.aegis");
    let (c, o, e) = h.run(&[
        "export",
        aegis.to_str().unwrap(),
        "--backup-passphrase-file",
        backup_pw.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "export: {e} {o}");

    let live2 = h._tmp.0.join("live2");
    write_secret_file(&live2, "another horse battery staple");
    let (c, o, e) = h.run(&[
        "--json",
        "import",
        aegis.to_str().unwrap(),
        "--backup-passphrase-file",
        backup_pw.to_str().unwrap(),
        "--new-passphrase-file",
        live2.to_str().unwrap(),
    ]);
    assert_ne!(c, 0, "import without --replace should fail: {o} {e}");
    assert!(
        e.to_lowercase().contains("already exists")
            || o.contains("already exists")
            || o.contains("\"code\""),
        "expected already-exists: stdout={o} stderr={e}"
    );
}

#[test]
fn import_replace_overwrites_and_search_finds_entry() {
    let src = Harness::new();
    src.run_pw(&["create"], &src.pwfile);
    src.run_pw(&["unlock"], &src.pwfile);
    let upsert = r#"{"op":"upsert_entry","entry":{"id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","folder_id":null,"name":"ImportedMail","urls":["https://mail.example"],"username":"ada","password":"inbox-secret","notes":"hi","custom_fields":[],"tags":[],"created_at":1,"updated_at":1}}"#;
    src.rpc_line(upsert);
    let backup_pw = src._tmp.0.join("backup-pw");
    write_secret_file(&backup_pw, "backup horse battery");
    let aegis = src._tmp.0.join("vault.aegis");
    let (c, o, e) = src.run(&[
        "export",
        aegis.to_str().unwrap(),
        "--backup-passphrase-file",
        backup_pw.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "export: {e} {o}");

    let dest = Harness::new();
    dest.run_pw(&["create"], &dest.pwfile);
    dest.run_pw(&["unlock"], &dest.pwfile);
    let (c, o, e) = dest.run(&["--json", "status"]);
    assert_eq!(c, 0, "dest status: {e} {o}");
    let dest_id_before = json_vault_id(&o).expect("dest vault_id");
    dest.rpc_line(r#"{"op":"upsert_entry","entry":{"id":"ffffffffffffffffffffffffffffffff","folder_id":null,"name":"Old","urls":[],"username":"u","password":"old-pw","notes":"","custom_fields":[],"tags":[],"created_at":1,"updated_at":1}}"#);
    dest.run(&["lock"]);
    dest.stop_agent();
    let live2 = dest._tmp.0.join("live2");
    write_secret_file(&live2, "another horse battery staple");
    let (c, o, e) = dest.run(&[
        "--json",
        "import",
        "--replace",
        "--backup-passphrase-file",
        backup_pw.to_str().unwrap(),
        "--new-passphrase-file",
        live2.to_str().unwrap(),
        aegis.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "import --replace: {e} {o}");

    let (c, o, e) = dest.run_pw(&["unlock"], &live2);
    assert_eq!(c, 0, "unlock imported: {e} {o}");
    let (c, o, e) = dest.run(&["--json", "status"]);
    assert_eq!(c, 0, "status after replace: {e} {o}");
    let dest_id_after = json_vault_id(&o).expect("dest vault_id after replace");
    assert_ne!(
        dest_id_before, dest_id_after,
        "ordinary --replace restore must mint a new vault_id"
    );
    let (c, o, e) = dest.run(&["search", "ImportedMail"]);
    assert_eq!(c, 0, "search: {e} {o}");
    assert!(o.contains("ImportedMail"), "{o}");
    assert!(!o.contains("inbox-secret"), "search leaked password: {o}");
    let (c, o, e) = dest.run(&["search", "Old"]);
    assert_eq!(c, 0, "{e} {o}");
    assert!(!o.contains("Old\t"), "old vault entry survived replace: {o}");
}

#[test]
fn import_preview_conflicts_with_replace() {
    let h = Harness::new();
    let dummy = h._tmp.0.join("x.aegis");
    fs::write(&dummy, b"not-a-vault").unwrap();
    let (c, o, e) = h.run(&[
        "import",
        "--preview",
        "--replace",
        dummy.to_str().unwrap(),
    ]);
    assert_ne!(c, 0, "preview+replace should fail: {o} {e}");
    assert!(
        e.contains("cannot be used with") || e.contains("conflict") || o.contains("cannot be used with"),
        "expected clap conflict: stdout={o} stderr={e}"
    );
}

#[test]
fn rpc_json_status_list_lock() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    h.run_pw(&["unlock"], &h.pwfile);
    let (c, o, e) = h.rpc_line(r#"{"op":"status"}"#);
    assert_eq!(c, 0, "{e} {o}");
    assert!(o.contains("\"type\":\"status\""), "{o}");
    assert!(o.contains("\"unlocked\":true"), "{o}");

    let upsert = r#"{"op":"upsert_entry","entry":{"id":"cccccccccccccccccccccccccccccccc","folder_id":null,"name":"X","urls":[],"username":"","password":"p","notes":"","custom_fields":[],"tags":[],"created_at":1,"updated_at":1}}"#;
    h.rpc_line(upsert);
    let (c, o, e) = h.rpc_line(r#"{"op":"list_summaries"}"#);
    assert_eq!(c, 0, "{e} {o}");
    assert!(o.contains("\"type\":\"summaries\""), "{o}");
    assert!(!o.contains("\"password\":\"p\""), "summaries leaked password");

    let (c, o, e) = h.rpc_line(r#"{"op":"lock"}"#);
    assert_eq!(c, 0, "{e} {o}");
    assert!(o.contains("\"type\":\"locked\"") || o.contains("\"type\":\"ok\""), "{o}");
}

#[test]
fn autolock_and_socket_mode() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    let mut child = h
        .cmd()
        .args(["agent", "--foreground", "--lock-after", "1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if h.runtime.join("agent.sock").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let sock = h.runtime.join("agent.sock");
    let meta = fs::metadata(&sock).expect("socket");
    assert_eq!(meta.permissions().mode() & 0o077, 0, "socket must be user-only");

    let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
    assert_eq!(c, 0, "unlock: {e} {o}");
    std::thread::sleep(Duration::from_millis(1500));
    let (c, o, e) = h.run(&["search"]);
    assert_ne!(c, 0, "should be auto-locked: {o} {e}");
    let _ = child.kill();
    h.stop_agent();
}

// ---------------------------------------------------------------------------
// Key derivation strength and `change-passphrase`
// ---------------------------------------------------------------------------

use aegis_common::crypto::aead;
use aegis_common::crypto::backup::BackupEnvelopeV2;
use aegis_common::crypto::envelope_v2::{unwrap_root_v2, MasterEnvelopeV2};
use aegis_common::crypto::kdf::{
    derive_backup_wrap_kek, derive_kek, Argon2ParamsV2, KdfContext, ARGON2_ALG_ARGON2ID,
    ARGON2_VERSION_19,
};
use aegis_common::crypto::transcript::{
    build_backup_payload_transcript, build_backup_wrap_transcript, build_master_wrap_transcript,
};
use aegis_common::file_store::FileStore;
use aegis_common::messages::{VaultRequest, VaultResponse};
use aegis_common::recovery_v2::SECRET_RECOVERY_V2;
use aegis_common::session_v2::SECRET_ENVELOPE_V2;
use aegis_common::vault::SecretStore;

const PW: &str = "correct horse battery staple";
const NEW_PW: &str = "a different horse battery staple";

fn params(memory_kib: u32) -> Argon2ParamsV2 {
    Argon2ParamsV2 {
        algorithm: ARGON2_ALG_ARGON2ID,
        version: ARGON2_VERSION_19,
        memory_kib,
        iterations: 1,
        parallelism: 1,
        salt: vec![7u8; 16],
        output_len: 32,
    }
}

fn envelope_bytes(data: &Path) -> Vec<u8> {
    FileStore::peek(data.join("secrets"), SECRET_ENVELOPE_V2).expect("stored v2 envelope")
}

fn envelope(data: &Path) -> MasterEnvelopeV2 {
    MasterEnvelopeV2::from_bytes(&envelope_bytes(data)).unwrap()
}

fn assert_normal_kdf(k: &Argon2ParamsV2) {
    assert_eq!(
        (k.memory_kib, k.iterations, k.parallelism),
        (65536, 3, 1),
        "expected normal-strength parameters"
    );
}

fn write_envelope(data: &Path, env: &MasterEnvelopeV2) {
    let mut store = FileStore::open(data.join("secrets")).unwrap();
    store.set(SECRET_ENVELOPE_V2, &env.to_bytes().unwrap());
}

/// Re-wrap the stored root under a below-floor KDF.
fn rewrap_small(data: &Path, pw: &str, memory_kib: u32) {
    let mut env = envelope(data);
    let root = unwrap_root_v2(pw, &env).unwrap();
    let kdf = params(memory_kib);
    let ctx = if memory_kib == 8 {
        kdf.import_context()
    } else {
        KdfContext::V2OpenExisting
    };
    let kek = derive_kek(pw, &kdf, ctx).unwrap();
    let vault_id = env.vault_id_bytes().unwrap();
    let aad = build_master_wrap_transcript(&vault_id, env.key_epoch, b"master");
    let (nonce, wrapped) = aead::seal(kek.as_bytes(), &aad, root.as_bytes()).unwrap();
    env.kdf = kdf;
    env.wrap_nonce = nonce.to_vec();
    env.wrapped_root_secret = wrapped;
    write_envelope(data, &env);
}

fn rewrap_backup_small(path: &Path, pw: &str, memory_kib: u32) {
    let mut env = BackupEnvelopeV2::from_bytes(&fs::read(path).unwrap()).unwrap();
    let id = env.container_id_bytes().unwrap();

    let old_aad = env.kdf.aad_bytes();
    let kek = derive_backup_wrap_kek(pw, &env.kdf, env.kdf.import_context()).unwrap();
    let key_pt = aead::open(
        kek.as_bytes(),
        &env.key_wrap_nonce,
        &build_backup_wrap_transcript(&id, &old_aad),
        &env.wrapped_backup_key,
    )
    .unwrap();
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_pt);
    let payload = aead::open(
        &key,
        &env.payload_nonce,
        &build_backup_payload_transcript(&id, &old_aad),
        &env.encrypted_payload,
    )
    .unwrap();

    let kdf = params(memory_kib);
    let aad = kdf.aad_bytes();
    let kek = derive_backup_wrap_kek(pw, &kdf, KdfContext::V2OpenExisting).unwrap();
    let (n, wrapped) =
        aead::seal(kek.as_bytes(), &build_backup_wrap_transcript(&id, &aad), &key).unwrap();
    env.key_wrap_nonce = n.to_vec();
    env.wrapped_backup_key = wrapped;
    let (n, sealed) =
        aead::seal(&key, &build_backup_payload_transcript(&id, &aad), &payload).unwrap();
    env.payload_nonce = n.to_vec();
    env.encrypted_payload = sealed;
    env.kdf = kdf;
    fs::write(path, env.to_bytes().unwrap()).unwrap();
}

fn upsert_mail(h: &Harness) {
    let (c, o, e) = h.rpc_line(
        r#"{"op":"upsert_entry","entry":{"id":"abababababababababababababababab","folder_id":null,"name":"Mail","urls":[],"username":"u","password":"inbox-secret","notes":"","custom_fields":[],"tags":[],"created_at":1,"updated_at":1}}"#,
    );
    assert_eq!(c, 0, "upsert: {e} {o}");
    assert!(!o.contains("\"type\":\"error\""), "upsert: {o}");
}

fn stop_and_wait(h: &Harness) {
    h.stop_agent();
    let start = Instant::now();
    loop {
        let (_, o, _) = h.run(&["agent", "status"]);
        if o.contains("not running") {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "agent did not stop: {o}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A locked vault with one entry, wrapped below the floor, with no agent running.
fn small_kdf_vault(memory_kib: u32) -> Harness {
    let h = Harness::new();
    let (c, o, e) = h.run_pw(&["create"], &h.pwfile);
    assert_eq!(c, 0, "create: {e} {o}");
    let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
    assert_eq!(c, 0, "unlock: {e} {o}");
    upsert_mail(&h);
    h.run(&["lock"]);
    stop_and_wait(&h);
    rewrap_small(&h.data, PW, memory_kib);
    assert_eq!(envelope(&h.data).kdf.memory_kib, memory_kib);
    h
}

fn pw_file(h: &Harness, name: &str, value: &str) -> PathBuf {
    let p = h._tmp.0.join(name);
    write_secret_file(&p, value);
    p
}

fn change(h: &Harness, current: &Path, new: &Path, json: bool) -> (i32, String, String) {
    let mut args = vec!["change-passphrase", "--new-passphrase-file", new.to_str().unwrap()];
    if json {
        args.insert(0, "--json");
    }
    h.run_pw(&args, current)
}

fn assert_small_kdf_warning(stderr: &str) {
    let line = stderr
        .lines()
        .find(|l| l.contains("warning") && l.contains("change-passphrase"))
        .unwrap_or_else(|| panic!("no KDF warning on stderr: {stderr:?}"));
    assert!(line.contains("65536"), "{line}");
}

fn assert_no_kdf_warning(stderr: &str) {
    assert!(
        !stderr.contains("warning") && !stderr.contains("change-passphrase"),
        "unexpected warning: {stderr:?}"
    );
}

fn run_stdin(mut c: Command, input: &[u8]) -> std::process::Output {
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn create_writes_normal_kdf_whatever_aegis_kdf_says() {
    for value in ["test", "TEST", "anything-else"] {
        let h = Harness::new();
        let out = h
            .cmd()
            .env("AEGIS_KDF", value)
            .arg("--passphrase-file")
            .arg(&h.pwfile)
            .arg("create")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "create: {stderr}");
        assert!(!stderr.contains("AEGIS_KDF") && !stderr.contains("warning"), "{stderr}");
        assert_normal_kdf(&envelope(&h.data).kdf);
    }
}

#[test]
fn rpc_create_export_and_import_use_normal_kdf_with_aegis_kdf_set() {
    let src = Harness::new();
    let dst = Harness::new();
    let ok = |mut c: Command, input: &[u8]| {
        c.env("AEGIS_KDF", "test");
        let out = run_stdin(c, input);
        let o = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{o} {}", String::from_utf8_lossy(&out.stderr));
        assert!(!o.contains("\"type\":\"error\""), "{o}");
    };
    for h in [&src, &dst] {
        let mut c = h.cmd();
        c.args(["agent"]);
        ok(c, b"");
    }

    let mut c = src.cmd();
    c.arg("rpc");
    ok(c, format!("{{\"op\":\"create_vault\",\"passphrase\":\"{PW}\"}}\n").as_bytes());
    assert_normal_kdf(&envelope(&src.data).kdf);

    let mut c = src.cmd();
    c.arg("--passphrase-file").arg(&src.pwfile).arg("unlock");
    ok(c, b"");

    let bpw = pw_file(&src, "bpw", "backup horse battery");
    let file = src._tmp.0.join("vault.aegis");
    let mut c = src.cmd();
    c.arg("export").arg(&file).arg("--backup-passphrase-file").arg(&bpw);
    ok(c, b"");
    assert_normal_kdf(&BackupEnvelopeV2::from_bytes(&fs::read(&file).unwrap()).unwrap().kdf);

    let npw = pw_file(&dst, "npw", NEW_PW);
    let mut c = dst.cmd();
    c.arg("import")
        .arg(&file)
        .arg("--backup-passphrase-file")
        .arg(&bpw)
        .arg("--new-passphrase-file")
        .arg(&npw);
    ok(c, b"");
    assert_normal_kdf(&envelope(&dst.data).kdf);
}

#[test]
fn small_kdf_vault_unlocks_with_warning_each_time() {
    let h = small_kdf_vault(8);
    let before = envelope_bytes(&h.data);
    for _ in 0..2 {
        let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
        assert_eq!(c, 0, "unlock: {e} {o}");
        assert!(o.starts_with("unlocked "), "{o}");
        assert!(!o.contains("warning"), "warning belongs on stderr: {o}");
        assert_small_kdf_warning(&e);
        assert!(e.contains("8 KiB"), "{e}");
        let (c, o, e) = h.run(&["search", "Mail"]);
        assert_eq!(c, 0, "search: {e} {o}");
        assert!(o.contains("Mail"), "{o}");
        assert_no_kdf_warning(&e);
        h.run(&["lock"]);
    }
    assert_eq!(envelope_bytes(&h.data), before, "unlock must not re-wrap");
}

#[test]
fn other_below_floor_sizes_unlock_and_warn_with_their_size() {
    let h = small_kdf_vault(1024);
    let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
    assert_eq!(c, 0, "unlock: {e} {o}");
    assert_small_kdf_warning(&e);
    assert!(e.contains("1024 KiB"), "{e}");
}

#[test]
fn json_and_rpc_unlock_keep_stdout_clean_and_warn_on_stderr() {
    let h = small_kdf_vault(8);

    let (c, o, e) = h.run_pw(&["--json", "unlock"], &h.pwfile);
    assert_eq!(c, 0, "{e} {o}");
    let v: serde_json::Value = serde_json::from_str(o.trim()).expect("one JSON object");
    assert_eq!(v["type"], "unlocked", "{o}");
    assert_eq!(o.trim().lines().count(), 1, "{o}");
    assert_small_kdf_warning(&e);

    // With the agent running, then one-shot without it.
    for agent in [true, false] {
        h.run(&["lock"]);
        if !agent {
            stop_and_wait(&h);
        }
        let (c, o, e) = h.rpc_line(&format!("{{\"op\":\"unlock\",\"passphrase\":\"{PW}\"}}"));
        assert_eq!(c, 0, "agent={agent}: {e} {o}");
        let v: serde_json::Value = serde_json::from_str(o.trim()).expect("one JSON object");
        assert_eq!(v["type"], "unlocked", "agent={agent}: {o}");
        assert_small_kdf_warning(&e);

        h.run(&["lock"]);
        let req = VaultRequest::Unlock { passphrase: PW.into() }.to_cbor().unwrap();
        let mut cmd = h.cmd();
        cmd.args(["rpc", "--cbor"]);
        let out = run_stdin(cmd, &req);
        let e = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "agent={agent}: {e}");
        let resp = VaultResponse::from_cbor(&out.stdout).expect("cbor response");
        assert!(matches!(resp, VaultResponse::Unlocked { .. }), "{resp:?}");
        assert_eq!(out.stdout, resp.to_cbor().unwrap(), "stdout holds the response only");
        assert_small_kdf_warning(&e);
    }
}

#[test]
fn recovery_unlock_of_small_kdf_vault_warns() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    h.run_pw(&["unlock"], &h.pwfile);
    let (c, o, e) = h.rpc_line(r#"{"op":"generate_recovery_key"}"#);
    assert_eq!(c, 0, "{e} {o}");
    let v: serde_json::Value = serde_json::from_str(o.trim()).unwrap();
    let key = v["recovery_key"].as_str().expect("recovery key").to_string();
    stop_and_wait(&h);
    rewrap_small(&h.data, PW, 8);

    let (c, o, e) = h.rpc_line(&format!(
        "{{\"op\":\"unlock_with_recovery\",\"recovery_key\":\"{key}\"}}"
    ));
    assert_eq!(c, 0, "{e} {o}");
    assert!(o.contains("\"type\":\"unlocked\""), "{o}");
    assert_small_kdf_warning(&e);
}

#[test]
fn normal_vault_and_failed_unlock_print_no_warning() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
    assert_eq!(c, 0, "{e} {o}");
    assert_no_kdf_warning(&e);

    let small = small_kdf_vault(8);
    let wrong = pw_file(&small, "wrong", "not the right passphrase");
    // One-shot path (rpc, no agent), then the agent path (unlock starts one).
    let (_, o, e) = small.rpc_line(r#"{"op":"unlock","passphrase":"not the right passphrase"}"#);
    assert!(o.contains("\"type\":\"error\""), "{o}");
    assert_no_kdf_warning(&e);
    let (c, o, e) = small.run_pw(&["unlock"], &wrong);
    assert_ne!(c, 0, "wrong passphrase must fail: {o}");
    assert_no_kdf_warning(&e);
}

#[test]
fn unlock_applies_kdf_caps_to_stored_envelopes() {
    let h = small_kdf_vault(8);
    let good = envelope(&h.data);
    let bad: [fn(&mut Argon2ParamsV2); 5] = [
        |k| k.iterations = 9,
        |k| k.parallelism = 5,
        |k| k.memory_kib = 262_145,
        |k| k.output_len = 16,
        |k| k.salt = vec![0; 8],
    ];
    for (i, f) in bad.iter().enumerate() {
        let mut env = good.clone();
        f(&mut env.kdf);
        write_envelope(&h.data, &env);
        let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
        assert_ne!(c, 0, "case {i} must be refused: {o}");
        assert_no_kdf_warning(&e);
        stop_and_wait(&h);
    }
}

#[test]
fn change_passphrase_rewraps_small_kdf_vault_at_normal_strength() {
    let h = small_kdf_vault(8);
    // Recovery envelope is added here so it can be compared across the change.
    let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
    assert_eq!(c, 0, "{e} {o}");
    let (c, o, e) = h.rpc_line(r#"{"op":"generate_recovery_key"}"#);
    assert_eq!(c, 0, "{e} {o}");
    let recovery = FileStore::peek(h.data.join("secrets"), SECRET_RECOVERY_V2).expect("recovery");
    let before = envelope(&h.data);
    assert_eq!(before.kdf.memory_kib, 8);

    let new = pw_file(&h, "new", NEW_PW);
    let (c, o, e) = change(&h, &h.pwfile, &new, false);
    assert_eq!(c, 0, "change: {e} {o}");
    assert_eq!(o.trim(), "ok");

    let after = envelope(&h.data);
    assert_normal_kdf(&after.kdf);
    assert_eq!(after.vault_id, before.vault_id);
    assert_eq!(after.key_epoch, before.key_epoch);
    assert_eq!(
        FileStore::peek(h.data.join("secrets"), SECRET_RECOVERY_V2).unwrap(),
        recovery
    );
    // The agent session stays unlocked.
    let (c, o, e) = h.run(&["search", "Mail"]);
    assert_eq!(c, 0, "search: {e} {o}");
    assert!(o.contains("Mail"), "{o}");

    h.run(&["lock"]);
    let (c, o, _) = h.run_pw(&["unlock"], &h.pwfile);
    assert_ne!(c, 0, "old passphrase must fail: {o}");
    let (c, o, e) = h.run_pw(&["unlock"], &new);
    assert_eq!(c, 0, "new passphrase: {e} {o}");
    assert_no_kdf_warning(&e);
    let (_, o, _) = h.run(&["search", "Mail"]);
    assert!(o.contains("Mail"), "{o}");
}

#[test]
fn change_passphrase_json_prints_ok() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    h.run_pw(&["unlock"], &h.pwfile);
    let new = pw_file(&h, "new", NEW_PW);
    let (c, o, e) = change(&h, &h.pwfile, &new, true);
    assert_eq!(c, 0, "{e} {o}");
    assert_eq!(o.trim(), r#"{"type":"ok"}"#);
    assert_normal_kdf(&envelope(&h.data).kdf);
}

#[test]
fn change_passphrase_needs_an_unlocked_agent() {
    let h = small_kdf_vault(8);
    let before = envelope_bytes(&h.data);
    let new = pw_file(&h, "new", NEW_PW);
    // No agent, then an agent that is running but locked.
    for agent in [false, true] {
        if agent {
            let (c, o, e) = h.run(&["agent"]);
            assert_eq!(c, 0, "{e} {o}");
        }
        let (c, o, e) = change(&h, &h.pwfile, &new, false);
        assert_ne!(c, 0, "agent={agent}: {o}");
        assert!(e.contains("Locked"), "agent={agent}: {e}");
        assert_eq!(envelope_bytes(&h.data), before, "agent={agent}");
    }
}

#[test]
fn refused_change_passphrase_leaves_envelope_unchanged() {
    let h = small_kdf_vault(8);
    let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
    assert_eq!(c, 0, "{e} {o}");
    let before = envelope_bytes(&h.data);
    let wrong = pw_file(&h, "wrong", "not the right passphrase");
    let new = pw_file(&h, "new", NEW_PW);
    let short = pw_file(&h, "short", "x");
    let open_mode = pw_file(&h, "open-mode", NEW_PW);
    fs::set_permissions(&open_mode, fs::Permissions::from_mode(0o644)).unwrap();

    for (name, current, next) in [
        ("wrong current", &wrong, &new),
        ("same passphrase", &h.pwfile, &h.pwfile),
        ("refused new passphrase", &h.pwfile, &short),
        ("new file mode", &h.pwfile, &open_mode),
    ] {
        let (c, o, e) = change(&h, current, next, false);
        assert_ne!(c, 0, "{name}: {o} {e}");
        assert_eq!(envelope_bytes(&h.data), before, "{name}");
    }
}

#[test]
fn change_passphrase_reads_both_passphrases_from_stdin_in_order() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    h.run_pw(&["unlock"], &h.pwfile);
    let mut cmd = h.cmd();
    cmd.args([
        "--passphrase-file",
        "-",
        "change-passphrase",
        "--new-passphrase-file",
        "-",
    ]);
    let out = run_stdin(cmd, format!("{PW}\n{NEW_PW}\n").as_bytes());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    h.run(&["lock"]);
    let new = pw_file(&h, "new", NEW_PW);
    let (c, o, e) = h.run_pw(&["unlock"], &new);
    assert_eq!(c, 0, "{e} {o}");
}

/// Run `cmd` on a new controlling terminal and answer each prompt in turn.
fn run_on_tty(mut cmd: Command, answers: &[(&str, &str)]) -> (bool, String) {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    use std::sync::{Arc, Mutex};

    let (mut master, mut slave) = (0, 0);
    // SAFETY: out-pointers are valid; name, termios and winsize may be null.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "openpty");
    // SAFETY: openpty returned two descriptors that nothing else owns.
    let (master, slave) =
        unsafe { (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave)) };
    cmd.stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave);
    // SAFETY: setsid and ioctl are async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    drop(cmd);

    let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = seen.clone();
    let mut reader = master.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    let text = || String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();

    let start = Instant::now();
    let mut writer = master;
    for (prompt, answer) in answers {
        while !text().contains(prompt) {
            if start.elapsed() > Duration::from_secs(60) {
                let _ = child.kill();
                panic!("no {prompt:?} prompt: {:?}", text());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        writer.write_all(format!("{answer}\n").as_bytes()).unwrap();
    }
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(120) {
            let _ = child.kill();
            panic!("command did not exit: {:?}", text());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    std::thread::sleep(Duration::from_millis(200));
    (status.success(), text())
}

#[test]
fn prompted_new_passphrase_is_asked_twice_and_must_match() {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    h.run_pw(&["unlock"], &h.pwfile);
    let before = envelope_bytes(&h.data);
    let cmd = || {
        let mut c = h.cmd();
        c.arg("--passphrase-file").arg(&h.pwfile).arg("change-passphrase");
        c
    };

    let (ok, out) = run_on_tty(
        cmd(),
        &[
            ("New passphrase: ", NEW_PW),
            ("Confirm new passphrase: ", "a mistyped horse battery"),
        ],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("passphrases do not match"), "{out}");
    assert_eq!(envelope_bytes(&h.data), before);

    let (ok, out) = run_on_tty(
        cmd(),
        &[
            ("New passphrase: ", NEW_PW),
            ("Confirm new passphrase: ", NEW_PW),
        ],
    );
    assert!(ok, "{out}");
    assert_ne!(envelope_bytes(&h.data), before);
}

#[test]
fn rotate_keys_on_small_kdf_vault_writes_normal_kdf() {
    let h = small_kdf_vault(8);
    let (c, o, e) = h.run_pw(&["unlock"], &h.pwfile);
    assert_eq!(c, 0, "{e} {o}");
    let (c, o, e) = h.rpc_line(&format!("{{\"op\":\"rotate_keys\",\"passphrase\":\"{PW}\"}}"));
    assert_eq!(c, 0, "{e} {o}");
    assert!(o.contains("\"type\":\"rotated\""), "{o}");
    assert_normal_kdf(&envelope(&h.data).kdf);
}

/// A normal export of a one-entry vault, re-sealed below the floor.
fn small_kdf_backup(memory_kib: u32) -> (Harness, PathBuf, PathBuf) {
    let h = Harness::new();
    h.run_pw(&["create"], &h.pwfile);
    h.run_pw(&["unlock"], &h.pwfile);
    upsert_mail(&h);
    let bpw = pw_file(&h, "bpw", "backup horse battery");
    let file = h._tmp.0.join("small.aegis");
    let (c, o, e) = h.run(&[
        "export",
        file.to_str().unwrap(),
        "--backup-passphrase-file",
        bpw.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "export: {e} {o}");
    rewrap_backup_small(&file, "backup horse battery", memory_kib);
    (h, file, bpw)
}

#[test]
fn small_kdf_backup_previews_and_imports_at_normal_strength() {
    let (_src, file, bpw) = small_kdf_backup(8);
    let dst = Harness::new();
    let npw = pw_file(&dst, "npw", NEW_PW);
    let (file, bpw) = (file.to_str().unwrap(), bpw.to_str().unwrap());

    let (c, o, e) = dst.run(&["import", "--preview", file, "--backup-passphrase-file", bpw]);
    assert_eq!(c, 0, "preview: {e} {o}");
    assert!(o.contains("backup_entries=1"), "{o}");

    let (c, o, e) = dst.run(&[
        "import",
        file,
        "--backup-passphrase-file",
        bpw,
        "--new-passphrase-file",
        npw.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "import: {e} {o}");
    assert_normal_kdf(&envelope(&dst.data).kdf);
    let (c, o, e) = dst.run_pw(&["unlock"], &npw);
    assert_eq!(c, 0, "{e} {o}");
    assert_no_kdf_warning(&e);
    let (_, o, _) = dst.run(&["search", "Mail"]);
    assert!(o.contains("Mail"), "{o}");
}

// ---------------------------------------------------------------------------
// Agent idle time and concurrent connections
// ---------------------------------------------------------------------------

use std::os::unix::net::UnixStream;
use std::process::{Child, Output};

/// A foreground agent that is killed and reaped when dropped.
struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_agent(h: &Harness, lock_after: u32, log: Option<&Path>) -> Agent {
    let mut c = h.cmd();
    c.args(["agent", "--foreground", "--lock-after", &lock_after.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    match log {
        Some(p) => {
            c.env("RUST_LOG", "info").stdout(fs::File::create(p).unwrap());
        }
        None => {
            c.stdout(Stdio::null());
        }
    }
    let agent = Agent(c.spawn().unwrap());
    let start = Instant::now();
    while UnixStream::connect(h.runtime.join("agent.sock")).is_err() {
        assert!(start.elapsed() < Duration::from_secs(30), "agent did not listen");
        std::thread::sleep(Duration::from_millis(20));
    }
    agent
}

/// Run a command, killing it and failing if it outlives `limit`.
fn bounded(mut c: Command, limit: Duration) -> Output {
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("command did not finish within {limit:?}: {c:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

const QUICK: Duration = Duration::from_secs(10);
const SLOW: Duration = Duration::from_secs(90);

fn text(out: &Output) -> String {
    format!(
        "status={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn bounded_run(h: &Harness, args: &[&str]) -> Output {
    let mut c = h.cmd();
    c.args(args);
    bounded(c, QUICK)
}

fn bounded_unlock(h: &Harness) -> Output {
    let mut c = h.cmd();
    c.arg("--passphrase-file").arg(&h.pwfile).arg("unlock");
    bounded(c, SLOW)
}

fn bounded_status(h: &Harness) -> String {
    let out = bounded_run(h, &["--json", "status"]);
    assert!(out.status.success(), "status: {}", text(&out));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn created_vault() -> Harness {
    let h = Harness::new();
    let (c, o, e) = h.run_pw(&["create"], &h.pwfile);
    assert_eq!(c, 0, "create: {e} {o}");
    h
}

fn unlock_ok(h: &Harness) {
    let out = bounded_unlock(h);
    assert!(out.status.success(), "unlock: {}", text(&out));
}

fn connect_sending(h: &Harness, bytes: &[u8]) -> UnixStream {
    let mut s = UnixStream::connect(h.runtime.join("agent.sock")).expect("connect");
    s.write_all(bytes).unwrap();
    s
}

/// Give the agent a moment to accept a connection made just before.
fn let_agent_accept() {
    std::thread::sleep(Duration::from_millis(200));
}

/// Poll `status` until it reports a locked vault, running `between` each time.
fn assert_locks_while_polling_status(h: &Harness, mut between: impl FnMut()) {
    let start = Instant::now();
    loop {
        between();
        if bounded_status(h).contains("\"unlocked\":false") {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(15), "vault stayed unlocked");
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[test]
fn status_requests_do_not_extend_the_idle_time() {
    let h = created_vault();
    let _agent = start_agent(&h, 2, None);
    unlock_ok(&h);
    let first = bounded_status(&h);
    assert!(first.contains("\"unlocked\":true"), "{first}");
    assert_locks_while_polling_status(&h, || {});
}

#[test]
fn first_status_after_the_idle_time_reports_locked() {
    let h = created_vault();
    let _agent = start_agent(&h, 1, None);
    unlock_ok(&h);
    std::thread::sleep(Duration::from_millis(1500));
    let status = bounded_status(&h);
    assert!(status.contains("\"unlocked\":false"), "{status}");
}

#[test]
fn other_requests_extend_the_idle_time() {
    let h = created_vault();
    let _agent = start_agent(&h, 4, None);
    unlock_ok(&h);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        let out = bounded_run(&h, &["search"]);
        assert!(out.status.success(), "after {:?}: {}", start.elapsed(), text(&out));
        std::thread::sleep(Duration::from_millis(500));
    }
    let status = bounded_status(&h);
    assert!(status.contains("\"unlocked\":true"), "{status}");
}

#[test]
fn requests_with_error_responses_extend_the_idle_time() {
    let h = created_vault();
    let _agent = start_agent(&h, 4, None);
    unlock_ok(&h);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        let (_, o, e) = h.rpc_line(r#"{"op":"get_entry","id":"00000000000000000000000000000000"}"#);
        assert!(o.contains("\"type\":\"error\""), "{o} {e}");
        assert!(!o.contains("\"code\":\"locked\""), "after {:?}: {o}", start.elapsed());
        std::thread::sleep(Duration::from_millis(500));
    }
    let status = bounded_status(&h);
    assert!(status.contains("\"unlocked\":true"), "{status}");
}

#[test]
fn agent_answers_while_another_client_is_idle() {
    let h = created_vault();
    let _agent = start_agent(&h, 300, None);
    let _idle = connect_sending(&h, b"");
    let_agent_accept();
    let status = bounded_status(&h);
    assert!(status.contains("\"has_vault\":true"), "{status}");
}

#[test]
fn agent_answers_while_clients_have_sent_part_of_a_frame() {
    let h = created_vault();
    let _agent = start_agent(&h, 300, None);
    let mut part_of_body = 100u32.to_le_bytes().to_vec();
    part_of_body.extend_from_slice(b"abc");

    {
        let _one = connect_sending(&h, &part_of_body);
        let_agent_accept();
        bounded_status(&h);
    }

    let _several = [
        connect_sending(&h, b""),
        connect_sending(&h, &[100, 0]),
        connect_sending(&h, &100u32.to_le_bytes()),
        connect_sending(&h, &part_of_body),
        connect_sending(&h, &part_of_body),
        connect_sending(&h, b""),
    ];
    let_agent_accept();
    for _ in 0..3 {
        bounded_status(&h);
    }
}

#[test]
fn agent_auto_locks_while_a_client_is_idle() {
    let h = created_vault();
    let log = h._tmp.0.join("agent.log");
    let _agent = start_agent(&h, 3, Some(&log));
    unlock_ok(&h);
    let lock_lines = || {
        fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("vault request") && l.contains("\"lock\""))
            .count()
    };
    let before = lock_lines();
    let _idle = connect_sending(&h, b"");
    // No further request: any lock from here on is the idle timer's.
    let start = Instant::now();
    while lock_lines() == before {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no auto-lock: {}",
            fs::read_to_string(&log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let out = bounded_run(&h, &["search"]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("Locked") || text(&out).contains("\"code\":\"locked\""), "{}", text(&out));
}

#[test]
fn unlock_search_and_lock_work_while_a_client_is_idle() {
    let h = created_vault();
    let _agent = start_agent(&h, 300, None);
    let _idle = connect_sending(&h, b"");
    let_agent_accept();
    unlock_ok(&h);
    let out = bounded_run(&h, &["search"]);
    assert!(out.status.success(), "search: {}", text(&out));
    let out = bounded_run(&h, &["lock"]);
    assert!(out.status.success(), "lock: {}", text(&out));
    let status = bounded_status(&h);
    assert!(status.contains("\"unlocked\":false"), "{status}");
}

/// Frames the agent rejects, then connections that end early.
fn send_bad_frames(h: &Harness) {
    let zero = 0u32.to_le_bytes();
    let too_large = u32::MAX.to_le_bytes();
    let undecodable = [3, 0, 0, 0, 0xff, 0xff, 0xff];
    let short_body = [100, 0, 0, 0, 1, 2, 3];
    for bytes in [&zero[..], &too_large[..], &undecodable[..], &short_body[..], &[100, 0][..], &[][..]] {
        drop(connect_sending(h, bytes));
    }
}

#[test]
fn agent_answers_after_an_invalid_frame() {
    let h = created_vault();
    let mut agent = start_agent(&h, 300, None);
    unlock_ok(&h);
    for _ in 0..3 {
        send_bad_frames(&h);
        let_agent_accept();
        let status = bounded_status(&h);
        assert!(status.contains("\"unlocked\":true"), "{status}");
    }
    assert!(agent.0.try_wait().unwrap().is_none(), "agent exited");
}

#[test]
fn invalid_and_incomplete_frames_do_not_extend_the_idle_time() {
    let h = created_vault();
    let _agent = start_agent(&h, 3, None);
    unlock_ok(&h);
    assert_locks_while_polling_status(&h, || send_bad_frames(&h));
}

#[test]
fn interrupted_agent_exits_while_a_client_is_idle() {
    let h = created_vault();
    let mut agent = start_agent(&h, 300, None);
    unlock_ok(&h);
    let _idle = connect_sending(&h, b"");
    let_agent_accept();
    // SAFETY: the pid belongs to a child that has not been reaped.
    let rc = unsafe { libc::kill(agent.0.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(rc, 0, "kill");
    let start = Instant::now();
    let status = loop {
        if let Some(s) = agent.0.try_wait().unwrap() {
            break s;
        }
        assert!(start.elapsed() < QUICK, "agent did not exit");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status:?}");
    assert!(!h.runtime.join("agent.sock").exists(), "socket left behind");
}

#[test]
fn other_below_floor_backups_are_refused() {
    let (_src, file, bpw) = small_kdf_backup(1024);
    let dst = Harness::new();
    let npw = pw_file(&dst, "npw", NEW_PW);
    let (file, bpw) = (file.to_str().unwrap(), bpw.to_str().unwrap());

    let (c, o, e) = dst.run(&["import", "--preview", file, "--backup-passphrase-file", bpw]);
    assert_ne!(c, 0, "preview: {e} {o}");
    let (c, o, e) = dst.run(&[
        "import",
        file,
        "--backup-passphrase-file",
        bpw,
        "--new-passphrase-file",
        npw.to_str().unwrap(),
    ]);
    assert_ne!(c, 0, "import: {e} {o}");
    assert!(FileStore::peek(dst.data.join("secrets"), SECRET_ENVELOPE_V2).is_none());
}
