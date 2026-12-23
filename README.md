# Sweep

A read-only developer disk inventory for macOS and Linux, written in Blood. This project is porting a subset of the artifact discovery and disk analysis features in [Mole](https://github.com/tw93/Mole). It is independent of the upstream project.

## Try it

Build with [Blood](https://blood-lang.org/) 0.0.19 and a C compiler. Blood handles discovery rules, traversal, accounting and output. A small POSIX adapter opens directories relative to their parents and reads metadata.

```sh
scripts/build-release.sh
./sweep scan "$PWD"
./sweep analyze "$PWD" --json
```

Use a physical directory path. On macOS, `pwd -P` resolves aliases such as `/tmp`. The scanner refuses symlinks in the supplied path and skips symlink entries. Start with one local project tree. Directory traversal may cross mounts and touch cloud-backed paths.

- `scan` lists the outermost recognized artifacts, largest first. `purge` is a read-only alias. Neither command removes anything.
- `analyze` totals the immediate children of the root recursively, including hidden files.
- `--json` returns the mode, total bytes, items with paths and byte counts, and the number of errors. Status 1 means an incomplete scan or output failure. Status 2 means invalid arguments. Directory depth is limited to 128 and names must be UTF-8.

Sizes are logical file lengths counted per directory entry. Hard links, sparse files and APFS clones can make this very different from recoverable space.

## Which directories qualify?

| Directory | Evidence required |
| --- | --- |
| node_modules | package.json plus matching lockfile and npm, pnpm or Yarn installation metadata |
| target | Cargo.toml or pom.xml |
| .next, .nuxt, .turbo, .parcel-cache | package.json |
| .pytest_cache, .mypy_cache, .ruff_cache | pyproject.toml or requirements.txt |
| venv, .venv | pyvenv.cfg inside the environment |

Discovery skips Git metadata and excludes candidates containing nested Git metadata, deployment keypair filenames or selected root project manifests. Sweep does not check the Git index, recent activity, running processes or local changes. Never pipe these results into a removal command.

## Reproduce the checks

```sh
blood check && blood lint && blood test
scripts/build-release.sh
python3 verify.py
git clone https://github.com/tw93/Mole.git reference
git -C reference checkout --detach e1180cc9e61de3461f4179e51d8da640848784bc
python3 benchmark.py --mole reference > samples.csv
```

The integration checks use temporary projects and compare file contents and metadata before and after scanning. The benchmark checks the exact candidate paths against the upstream shell function on each run. It independently checks both Sweep modes against known byte counts. Omit `--mole reference` to benchmark Sweep alone.

The [reference workflow](.github/workflows/reference.yml) runs the five upstream purge test files on a disposable macOS runner. These test the original shell functions, including deletion and menu behavior outside Sweep's scope. They do not measure Sweep compatibility.

## Timings on generated projects

[Raw samples](benchmarks/linux.csv) on Linux x86-64, Intel Core i9-9900K. Medians in milliseconds over 11 fresh processes after one warm-up, rotating command order. Each project contains one .next, target or .pytest_cache directory filled with 2 KiB files.

| Projects | Files per artifact | Sweep scan | Sweep analyze | Mole discovery via find |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 10 | 0.765 | 0.727 | 122.802 |
| 60 | 10 | 2.205 | 2.206 | 477.343 |
| 3 | 2,000 | 8.260 | 8.256 | 124.200 |

[macOS 15 raw samples](benchmarks/macos.csv) from [the same checks on GitHub Actions](https://github.com/iarmankhan/sweep/actions/runs/51299803361), also in milliseconds.

| Projects | Files per artifact | Sweep scan | Sweep analyze | Mole discovery via find |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 10 | 4.262 | 3.876 | 582.795 |
| 60 | 10 | 8.465 | 7.888 | 5115.510 |
| 3 | 2,000 | 13.559 | 13.657 | 480.168 |

Mole timings include starting Bash, sourcing the module and running `scan_purge_targets` with `MO_USE_FIND=1`. Sweep includes startup and JSON output. These fixtures exercise shared discovery rules only. Mole supports many more rules. The measurements do not establish general performance on real developer trees, full purge parity or any comparison to Mole’s interactive analyzer.

## License

GPL-3.0. The reference for the discovery rules is [Mole's project scanner](https://github.com/tw93/Mole/blob/e1180cc9e61de3461f4179e51d8da640848784bc/lib/clean/project.sh) by Tw93 and contributors.
