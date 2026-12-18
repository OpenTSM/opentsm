# opentsm-verify: Kani proofs

Run all 18 harnesses (`K1`-`K18`) with:

```bash
cargo kani -p opentsm-verify --output-format=terse
```

`cargo test --workspace` only builds this crate; proofs run under Kani.
