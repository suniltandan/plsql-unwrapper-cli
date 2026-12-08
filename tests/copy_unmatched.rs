use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn copy_project(input: &Path, output: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_unwrap"))
        .arg("-i")
        .arg(input)
        .args(["-p", r"\.plb$", "--copy-unmatched", "-o"])
        .arg(output)
        .output()
        .unwrap()
}

#[test]
fn keeps_paths_names_and_binary_contents_on_repeated_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path();
    let output = input.join("out");
    fs::create_dir_all(input.join("hr/empty")).unwrap();
    let wrapped = concat!(
        "ab cd\n",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAwbpnnm7+fMr2ywFxaodfX6rh0K7jAMv7SXqWZgQgtK7iBxy05pgpIvbg=\n/\n"
    );
    fs::write(input.join("hr/demo.plb"), wrapped).unwrap();
    fs::write(input.join(".data"), [0xff, 0x00]).unwrap();
    for _ in 0..2 {
        let run = copy_project(input, &output);
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(
            fs::read_to_string(output.join("hr/demo.plb")).unwrap(),
            "CREATE OR REPLACE PROCEDURE demo AS BEGIN NULL; END;\n/\n"
        );
        assert_eq!(
            fs::read_to_string(input.join("hr/demo.plb")).unwrap(),
            wrapped
        );
        assert_eq!(fs::read(output.join(".data")).unwrap(), [0xff, 0x00]);
        assert!(output.join("hr/empty").is_dir());
        assert!(!output.join("hr/demo_unwrapped.plb").exists());
        assert!(!output.join("out").exists());
    }
}

#[test]
fn copies_original_and_reports_error_when_unwrap_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("out");
    fs::write(tmp.path().join("invalid.plb"), [0xfe, 0x00]).unwrap();
    let run = copy_project(tmp.path(), &output);
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("invalid.plb"));
    assert_eq!(fs::read(output.join("invalid.plb")).unwrap(), [0xfe, 0x00]);
}
