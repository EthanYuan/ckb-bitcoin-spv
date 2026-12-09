"""Build and execute the CKB-VM tests using only the locked dependencies."""

import json
import os
import shlex
from pathlib import Path
import subprocess


def main():
    target = "riscv64imac-unknown-none-elf"
    locked = ["--locked", "--offline"]
    metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", *locked]))
    (ckb_std,) = (p for p in metadata["packages"] if p["name"] == "ckb-std")
    include = Path(ckb_std["manifest_path"]).parent / "c" / "ckb-c-stdlib" / "libc"
    env = os.environ.copy()
    env["CC_riscv64imac_unknown_none_elf"] = env.get("CLANG", "clang")
    # rust-bitcoin's secp256k1 C sources use headers shipped with the locked ckb-std.
    env["CC_SHELL_ESCAPED_FLAGS"] = "1"
    env["CFLAGS_riscv64imac_unknown_none_elf"] = shlex.join(
        ["--target=riscv64", "-march=rv64imc", "-mabi=lp64", "-nostdinc", "-nostdlib",
         "-DCKB_DECLARATION_ONLY", f"-I{include}"]
    )
    vm = [*locked, "--release", "--target", target, "-p", "spv-test-contract", "-p", "sighash-test-contract",
          "-p", "commit-test-contract", "-p", "cell-rules-test-contract", "--features", "ckb-vm"]
    subprocess.run(["cargo", "clippy", *vm, "--", "-D", "warnings"], env=env, check=True)
    subprocess.run(["cargo", "build", *vm], env=env, check=True)
    release = Path(metadata["target_directory"]) / target / "release"
    env["BTC_CKB_SPV_TIME_TEST_ELF"] = str(release / "spv-time-test-contract")
    env["BTC_CKB_SPV_TEST_ELF"] = str(release / "spv-test-contract")
    env["BTC_CKB_SIGHASH_TEST_ELF"] = str(release / "sighash-test-contract")
    env["BTC_CKB_COMMIT_TEST_ELF"] = str(release / "commit-test-contract")
    env["BTC_CKB_RULES_TEST_ELF"] = str(release / "cell-rules-test-contract")
    subprocess.run(["cargo", "test", *locked, "--workspace"], env=env, check=True)


if __name__ == "__main__":
    main()
