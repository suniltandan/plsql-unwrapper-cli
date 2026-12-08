use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn auto(input: &Path, output: &Path, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_unwrap"))
        .args(["--auto", "-i"])
        .arg(input)
        .arg("-o")
        .arg(output)
        .args(options)
        .output()
        .unwrap()
}

const WRAPPED: &str = concat!(
    "prompt Installing demo\r\ncreate or replace procedure demo wrapped\r\n",
    "a000000\r\n1\r\nabcd\r\nb\r\n22 38\r\n",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAwbpnnm7+fMr2ywFxaodfX6rh0K7jAMv7SXqWZgQgtK7iBxy05pgpIvbg=\r\n/\r\n"
);
const SQL: &str = "CREATE OR REPLACE PROCEDURE demo AS BEGIN NULL; END;\n/\n";

#[test]
fn detects_contents_and_copies_other_files_under_original_names() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("src");
    let output = tmp.path().join("out");
    fs::create_dir_all(input.join("hr")).unwrap();
    fs::write(input.join("hr/package"), WRAPPED).unwrap();
    fs::write(
        input.join("plain.plb"),
        "-- wrapped\nselect 'wrapped' from dual;",
    )
    .unwrap();
    fs::write(input.join("binary"), [0, 0xff, 0x10]).unwrap();
    let run = auto(&input, &output, &["--copy-unmatched"]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(fs::read_to_string(output.join("hr/package")).unwrap(), SQL);
    for name in ["plain.plb", "binary"] {
        assert_eq!(
            fs::read(output.join(name)).unwrap(),
            fs::read(input.join(name)).unwrap()
        );
    }
    let filtered = tmp.path().join("filtered");
    let run = auto(&input, &filtered, &["-p", r"\.plb$"]);
    assert!(run.status.success());
    assert!(!filtered.exists());
}

#[test]
fn single_files_use_the_existing_output_naming_and_report_corrupt_wrappers() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("script.txt");
    let output = tmp.path().join("out");
    fs::write(&input, WRAPPED).unwrap();
    assert!(auto(&input, &output, &[]).status.success());
    assert_eq!(
        fs::read_to_string(output.join("script_unwrapped.txt")).unwrap(),
        SQL
    );

    fs::write(
        &input,
        "create procedure demo wrapped\na000000\n1\nabcd\n22 38\n%%%\n/\n",
    )
    .unwrap();
    let run = auto(&input, &output, &[]);
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("Base64 decode error"));
}
