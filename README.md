# unwrap — PL/SQL Bulk Unwrapper

A fast, cross-platform CLI tool to unwrap Oracle PL/SQL 10g+ wrapped code.

Written in Rust — single binary, no runtime dependencies, works on **macOS**, **Linux**, and **Windows**.

## Installation

Download the latest binary for your platform from the [Releases](../../releases) page and place it in your `PATH`.

### From source

```bash
cargo install --path .
```

Or build manually:

```bash
cargo build --release
cp target/release/unwrap /usr/local/bin/
```

## Usage

```bash
# Unwrap all .pkw and .plb files in a directory (recursive)
unwrap -i ./my_wrapped_files -p '\.(pkw|plb)$'

# Unwrap a single file
unwrap -i ./package.plb -p '\.plb$'

# Unwrap to a specific output directory
unwrap -i ./my_wrapped_files -p '\.(pkw|plb|pks)$' -o ./output

# Keep subfolders when writing to the output directory
unwrap -i ./my_wrapped_files -p '\.plb$' -o ./output --preserve-structure

# Copy the project tree and unwrap matching files under their original names
unwrap -i ./my_wrapped_files -p '\.plb$' -o ./output --copy-unmatched

# Detect wrapped files by content and copy the entire tree under its original names
unwrap -i ./my_wrapped_files --auto --copy-unmatched -o ./output
```

### Options

| Option | Short | Description |
|---|---|---|
| `--input <PATH>` | `-i` | Input file or directory path (required) |
| `--pattern <REGEX>` | `-p` | Regex to match filenames (optional with `--auto`) |
| `--auto` | | Detect the Oracle 10g+ wrapper header in each file. Add `-p` to scan only matching filenames. |
| `--output-dir <DIR>` | `-o` | Output directory (default: same as input file) |
| `--preserve-structure` | | Mirror subfolders under the output directory, relative to the input directory |
| `--copy-unmatched` | | Copy the input directory tree, unwrap matches, and keep original filenames. Requires `-o`. |
| `--help` | `-h` | Print help |
| `--version` | `-V` | Print version |

`--auto` works with a single file or a directory. It skips plain SQL and other
files, even if they have a PL/SQL extension. Combine it with `--copy-unmatched`
to include those files in the output. A detected wrapper with an unreadable
payload is reported as an error.

### Output naming

`filename.ext` → `filename_unwrapped.ext`

For example:
- `my_package.pkb` → `my_package_unwrapped.pkb`
- `utils.plb` → `utils_unwrapped.plb`

With `-o ./output --preserve-structure`, the tool writes
`my_wrapped_files/hr/packages/payroll.plb` to `output/hr/packages/payroll_unwrapped.plb`.
With `-o ./output` alone, it writes `output/payroll_unwrapped.plb`.

With `--copy-unmatched`, the unwrapped file is `output/hr/packages/payroll.plb`.
Unmatched files are copied byte for byte, including binary files and dotfiles.
This mode preserves subfolders automatically, including empty directories, and skips
symbolic links. If a matching file fails to unwrap, the tool copies the original
bytes, reports the filename, and exits with an error.

## How it works

Oracle 10g+ wraps PL/SQL source code using:
1. **Base64 encoding** of the payload
2. A 20-byte header (SHA-1 hash)
3. A **256-byte substitution cipher**
4. **zlib compression**

This tool reverses the process:
1. Extracts the base64 payload from the wrapped file
2. Decodes base64
3. Skips the 20-byte Oracle header
4. Applies the reverse substitution cipher
5. Decompresses with zlib
6. Outputs clean `CREATE OR REPLACE ...` PL/SQL source

## Supported file types

Any Oracle wrapped file format, including:
- `.plb` (PL/SQL body)
- `.pkb` (package body)
- `.pks` (package spec)
- `.pkw` (wrapped package)
- `.fnc`, `.prc`, `.trg`, etc.

## License

[MIT](LICENSE)
