# Sweep

A read-only developer disk inventory for macOS and Linux, written in Blood. This project is porting a subset of the artifact discovery and disk analysis features in [Mole](https://github.com/tw93/Mole). It is independent of the upstream project.

The [reference workflow](.github/workflows/reference.yml) runs the five upstream purge test files on a disposable macOS runner. These test the original shell functions, including deletion and menu behavior outside Sweep's scope. They do not measure Sweep compatibility.

## License

GPL-3.0. The reference for the discovery rules is [Mole's project scanner](https://github.com/tw93/Mole/blob/e1180cc9e61de3461f4179e51d8da640848784bc/lib/clean/project.sh) by Tw93 and contributors.
