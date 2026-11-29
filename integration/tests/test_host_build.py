import pytest
from legacy_salus_zkre.run import build_command


def test_linux_uses_upstream_toolchain():
    cmd = build_command('Linux', 'x86_64')
    assert '//:salus-all' in cmd
    assert not any('darwin' in arg or 'override_repository' in arg for arg in cmd)


def test_macos_uses_explicit_toolchain_override():
    cmd = build_command('Darwin', 'arm64')
    assert '--host_cpu=darwin' in cmd
    assert any('aarch64-macos_riscv64_elf_toolchain=' in arg for arg in cmd)


def test_unsupported_host_fails_clearly():
    with pytest.raises(RuntimeError, match='Linux x86_64'):
        build_command('Linux', 'aarch64')
