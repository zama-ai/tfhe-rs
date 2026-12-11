# Recipes of the tooling and python modules that the recipes of other modules depend on, imported by
# those modules: a module cannot depend on a recipe of another module, each of these runs the recipe
# of the same name through a nested call to just. PYTHON_VENV is passed on, the nested call does not
# see a value set on the command line for the calling module.

[private]
install_rs_check_toolchain:
    @{{ JUST }} tooling::install_rs_check_toolchain

[private]
install_cargo_nextest:
    @{{ JUST }} tooling::install_cargo_nextest

[private]
install_cargo_cross:
    @{{ JUST }} tooling::install_cargo_cross

[private]
install_cargo_afl:
    @{{ JUST }} tooling::install_cargo_afl

[private]
install_cargo_audit:
    @{{ JUST }} tooling::install_cargo_audit

[private]
install_cargo_deny:
    @{{ JUST }} tooling::install_cargo_deny

[private]
install_dieharder:
    @{{ JUST }} tooling::install_dieharder

[private]
install_mlc:
    @{{ JUST }} tooling::install_mlc

[private]
install_taplo:
    @{{ JUST }} tooling::install_taplo

[private]
install_typos_checker:
    @{{ JUST }} tooling::install_typos_checker

[private]
install_zizmor:
    @{{ JUST }} tooling::install_zizmor

[private]
check_actionlint_installed:
    @{{ JUST }} tooling::check_actionlint_installed

[private]
check_default_toolchain_msrv:
    @{{ JUST }} tooling::check_default_toolchain_msrv

[private]
check_linelint_installed:
    @{{ JUST }} tooling::check_linelint_installed

[private]
check_linelint_installed_ci:
    @{{ JUST }} tooling::check_linelint_installed_ci

[private]
check_nvm_installed:
    @{{ JUST }} tooling::check_nvm_installed

[private]
setup_python_venv:
    @{{ JUST }} python::PYTHON_VENV={{ quote(PYTHON_VENV) }} python::setup_python_venv
