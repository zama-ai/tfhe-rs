# Recipes of the zk module of tfhe and of tfhe-zk-pok: tests

# Run the tests for the zk module of the TFHE-rs crate
[group('test')]
test_zk: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,zk-pok -p tfhe -- zk::

# Run tfhe-zk-pok tests
[group('test')]
test_zk_pok:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-zk-pok
